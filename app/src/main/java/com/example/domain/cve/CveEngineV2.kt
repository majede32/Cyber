package com.example.domain.cve

import kotlin.math.max
import kotlin.math.roundToInt

enum class CveVerdict(val code: String, val labelAr: String) {
    MATCH("MATCH", "تطابق موثوق"),
    NO_MATCH("NO_MATCH", "لا يوجد تطابق"),
    INSUFFICIENT_EVIDENCE("INSUFFICIENT_EVIDENCE", "أدلة غير كافية");

    companion object {
        fun fromCode(code: String): CveVerdict =
            entries.firstOrNull { it.code.equals(code, ignoreCase = true) }
                ?: INSUFFICIENT_EVIDENCE
    }
}

enum class MatchOperator {
    AND,
    OR
}

data class ParsedCpe(
    val raw: String,
    val format: String, // "2.3" or "2.2"
    val part: String,
    val vendor: String,
    val product: String,
    val version: String,
    val update: String = "*"
)

data class AffectedRangeRule(
    val cveId: String,
    val vendor: String,
    val product: String,
    val exactVersion: String? = null,
    val versionStartIncluding: String? = null,
    val versionStartExcluding: String? = null,
    val versionEndIncluding: String? = null,
    val versionEndExcluding: String? = null,
    val severity: String = "UNKNOWN",
    val summary: String = "",
    val cvssScore: Double? = null,
    val cvssVector: String = "",
    val nodeOperator: String = "OR",
    val nodeId: String = ""
)

data class CpeApplicabilityNode(
    val operator: MatchOperator = MatchOperator.OR,
    val negate: Boolean = false,
    val rules: List<AffectedRangeRule> = emptyList(),
    val children: List<CpeApplicabilityNode> = emptyList()
)

data class TargetIdentity(
    val vendor: String,
    val product: String,
    val version: String,
    val rawCpe: String = ""
)

data class EvaluationStep(
    val title: String,
    val passed: Boolean?, // true = verified match, false = refuted, null = inconclusive
    val detail: String
)

data class CveEvaluationResult(
    val cveId: String,
    val verdict: CveVerdict,
    val confidenceScore: Int, // 0..100
    val severity: String,
    val targetNormalized: TargetIdentity,
    val ruleVendor: String,
    val ruleProduct: String,
    val versionRangeDescription: String,
    val steps: List<EvaluationStep>,
    val cvssScore: Double? = null,
    val cvssVector: String = "",
    val riskScore: Int = 0, // 0..100 conservative risk index
    val riskLevel: String = "NONE", // CRITICAL, HIGH, MEDIUM, LOW, REVIEW, NONE
    val summary: String = ""
) {
    fun formatTrace(): String = buildString {
        steps.forEachIndexed { idx, step ->
            val marker = when (step.passed) {
                true -> "[OK]"
                false -> "[NO]"
                null -> "[?]"
            }
            append("${idx + 1}. $marker ${step.title}: ${step.detail}")
            if (idx < steps.lastIndex) append('\n')
        }
    }
}

object RiskScorer {
    fun severityFromCvss(score: Double?): String {
        if (score == null) return "UNKNOWN"
        return when {
            score >= 9.0 -> "CRITICAL"
            score >= 7.0 -> "HIGH"
            score >= 4.0 -> "MEDIUM"
            score > 0.0 -> "LOW"
            else -> "NONE"
        }
    }

    fun normalizeSeverity(rawSeverity: String, cvssScore: Double?): String {
        val upper = rawSeverity.trim().uppercase()
        return if (upper.isNotBlank() && upper != "UNKNOWN") {
            upper
        } else {
            severityFromCvss(cvssScore)
        }
    }

    fun baseScoreFromSeverity(severity: String, cvssScore: Double?): Double {
        if (cvssScore != null && cvssScore in 0.0..10.0) return cvssScore
        return when (severity.uppercase()) {
            "CRITICAL" -> 9.5
            "HIGH" -> 7.8
            "MEDIUM" -> 5.5
            "LOW" -> 2.8
            "NONE" -> 0.0
            else -> 5.0
        }
    }

    /**
     * Conservative Risk Index (0..100):
     * - NO_MATCH => 0 (NONE)
     * - INSUFFICIENT_EVIDENCE => capped review score (REVIEW) so analysts triage without false alarm
     * - MATCH => CVSS/severity base scaled by confidence
     */
    fun compute(
        verdict: CveVerdict,
        severity: String,
        cvssScore: Double?,
        confidenceScore: Int
    ): Pair<Int, String> {
        val conf = confidenceScore.coerceIn(0, 100) / 100.0
        val base100 = baseScoreFromSeverity(severity, cvssScore) * 10.0
        return when (verdict) {
            CveVerdict.NO_MATCH -> 0 to "NONE"
            CveVerdict.INSUFFICIENT_EVIDENCE -> {
                val reviewScore = (base100 * 0.35 * (0.4 + 0.6 * conf)).roundToInt().coerceIn(5, 45)
                reviewScore to "REVIEW"
            }
            CveVerdict.MATCH -> {
                val score = (base100 * (0.65 + 0.35 * conf)).roundToInt().coerceIn(1, 100)
                val level = when {
                    score >= 85 -> "CRITICAL"
                    score >= 65 -> "HIGH"
                    score >= 40 -> "MEDIUM"
                    else -> "LOW"
                }
                score to level
            }
        }
    }
}

object CpeParser {
    fun parse(input: String): ParsedCpe? {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return null

        // CPE 2.3 formatted string: cpe:2.3:part:vendor:product:version:update:...
        if (trimmed.startsWith("cpe:2.3:", ignoreCase = true)) {
            val parts = splitEscaped(trimmed)
            if (parts.size < 6) return null
            return ParsedCpe(
                raw = trimmed,
                format = "2.3",
                part = normalizeToken(parts.getOrNull(2).orEmpty()),
                vendor = normalizeToken(parts.getOrNull(3).orEmpty()),
                product = normalizeToken(parts.getOrNull(4).orEmpty()),
                version = normalizeVersionToken(parts.getOrNull(5).orEmpty()),
                update = normalizeVersionToken(parts.getOrNull(6).orEmpty())
            )
        }

        // CPE 2.2 URI: cpe:/part:vendor:product:version:...
        if (trimmed.startsWith("cpe:/", ignoreCase = true)) {
            val body = trimmed.substring(5)
            val parts = body.split(':')
            if (parts.size < 3) return null
            return ParsedCpe(
                raw = trimmed,
                format = "2.2",
                part = normalizeToken(parts.getOrNull(0).orEmpty()),
                vendor = normalizeToken(parts.getOrNull(1).orEmpty()),
                product = normalizeToken(parts.getOrNull(2).orEmpty()),
                version = normalizeVersionToken(parts.getOrNull(3).orEmpty())
            )
        }

        return null
    }

    fun normalizeToken(value: String): String {
        val cleaned = value.trim()
            .lowercase()
            .replace("\\", "")
            .replace(Regex("[\\s\\-]+"), "_")
            .replace(Regex("[^a-z0-9_.*]"), "")
            .trim('_')
        return if (cleaned == "-" || cleaned == "*" || cleaned == "any" || cleaned == "na") "" else cleaned
    }

    fun normalizeVersionToken(value: String): String {
        val cleaned = value.trim()
        return if (cleaned == "-" || cleaned == "*" || cleaned.equals("any", true) || cleaned.equals("na", true)) {
            ""
        } else {
            cleaned
        }
    }

    private fun splitEscaped(input: String): List<String> {
        val result = mutableListOf<String>()
        val current = StringBuilder()
        var escaped = false
        for (ch in input) {
            if (escaped) {
                current.append(ch)
                escaped = false
            } else if (ch == '\\') {
                escaped = true
            } else if (ch == ':') {
                result.add(current.toString())
                current.setLength(0)
            } else {
                current.append(ch)
            }
        }
        result.add(current.toString())
        return result
    }
}

object VersionComparator {
    private val versionPattern = Regex(
        """^v?(\d+(?:\.\d+)*)(?:[-._~]?((?:alpha|beta|rc|pre|dev|snapshot|patch|pl|a|b|p))[-._]?(\d*(?:\.\d+)*))?(.*)$""",
        RegexOption.IGNORE_CASE
    )
    private val distroSuffixPattern = Regex(
        """(ubuntu[\d.]*|debian[\d.]*|deb\d+u\d+|~bpo\d+|~deb\d+|~esm\d+|\.el\d+(?:_\d+)?|\.fc\d+|\.rhel\d+|alpine|kali\d*|-r\d+\b|\+ds\d*|\+dfsg\d*)""",
        RegexOption.IGNORE_CASE
    )

    data class ParsedVersion(
        val segments: List<Int>,
        val stageRank: Int, // -5 dev, -4 snapshot, -3 alpha, -2 beta, -1 rc/pre, 0 release, 1 patch (pN/plN)
        val stageNumbers: List<Int>,
        val hasDistroSuffix: Boolean,
        val distroSuffixMatch: String = "",
        val isPreRelease: Boolean = stageRank < 0
    )

    fun parse(raw: String): ParsedVersion? {
        val trimmed = raw.trim().substringBefore('+')
        if (trimmed.isEmpty()) return null
        val match = versionPattern.matchEntire(trimmed) ?: return null
        val segments = match.groupValues[1].split('.').mapNotNull { it.toIntOrNull() }
        if (segments.isEmpty()) return null

        val stageText = match.groupValues[2].lowercase()
        val stageNumStr = match.groupValues[3]
        val stageNumbers = if (stageNumStr.isNotBlank()) {
            stageNumStr.split('.').mapNotNull { it.toIntOrNull() }
        } else {
            emptyList()
        }
        val stageRank = when (stageText) {
            "dev" -> -5
            "snapshot" -> -4
            "a", "alpha" -> -3
            "b", "beta" -> -2
            "rc", "pre" -> -1
            "p", "patch", "pl" -> 1
            "" -> 0
            else -> 0
        }
        val distroMatch = distroSuffixPattern.find(raw.trim())
        val hasDistroSuffix = distroMatch != null

        return ParsedVersion(
            segments = segments,
            stageRank = stageRank,
            stageNumbers = stageNumbers,
            hasDistroSuffix = hasDistroSuffix,
            distroSuffixMatch = distroMatch?.value.orEmpty(),
            isPreRelease = stageRank < 0
        )
    }

    /** Returns null if either version cannot be reliably parsed. */
    fun compare(leftRaw: String, rightRaw: String): Int? {
        val left = parse(leftRaw) ?: return null
        val right = parse(rightRaw) ?: return null

        val maxLen = max(left.segments.size, right.segments.size)
        for (i in 0 until maxLen) {
            val l = left.segments.getOrElse(i) { 0 }
            val r = right.segments.getOrElse(i) { 0 }
            if (l != r) return l.compareTo(r)
        }
        if (left.stageRank != right.stageRank) return left.stageRank.compareTo(right.stageRank)
        val maxStage = max(left.stageNumbers.size, right.stageNumbers.size)
        for (i in 0 until maxStage) {
            val l = left.stageNumbers.getOrElse(i) { 0 }
            val r = right.stageNumbers.getOrElse(i) { 0 }
            if (l != r) return l.compareTo(r)
        }
        return 0
    }
}

object CveEngineV2 {

    /**
     * Conservative identity + version evaluation with CVSS risk propagation.
     * Similarity between product names alone is NEVER treated as a vulnerability match.
     */
    fun evaluate(targetInput: TargetIdentity, rule: AffectedRangeRule): CveEvaluationResult {
        val steps = mutableListOf<EvaluationStep>()
        val resolvedSeverity = RiskScorer.normalizeSeverity(rule.severity, rule.cvssScore)

        val parsedTargetCpe = if (targetInput.rawCpe.isNotBlank()) CpeParser.parse(targetInput.rawCpe) else null
        val targetVendor = CpeParser.normalizeToken(
            targetInput.vendor.ifBlank { parsedTargetCpe?.vendor.orEmpty() }
        )
        val targetProduct = CpeParser.normalizeToken(
            targetInput.product.ifBlank { parsedTargetCpe?.product.orEmpty() }
        )
        val targetVersion = CpeParser.normalizeVersionToken(
            targetInput.version.ifBlank { parsedTargetCpe?.version.orEmpty() }
        )

        val ruleVendor = CpeParser.normalizeToken(rule.vendor)
        val ruleProduct = CpeParser.normalizeToken(rule.product)
        val rangeDesc = describeRange(rule)

        val normalizedTarget = TargetIdentity(
            vendor = targetVendor,
            product = targetProduct,
            version = targetVersion,
            rawCpe = targetInput.rawCpe.trim()
        )

        fun buildResult(
            verdict: CveVerdict,
            confidence: Int
        ): CveEvaluationResult {
            val (riskScore, riskLevel) = RiskScorer.compute(verdict, resolvedSeverity, rule.cvssScore, confidence)
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = verdict,
                confidenceScore = confidence,
                severity = resolvedSeverity,
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps,
                cvssScore = rule.cvssScore,
                cvssVector = rule.cvssVector,
                riskScore = riskScore,
                riskLevel = riskLevel,
                summary = rule.summary
            )
        }

        // Step 1: Product Identity (strict — no fuzzy matching as proof!)
        if (targetProduct.isBlank() || ruleProduct.isBlank()) {
            steps.add(
                EvaluationStep(
                    title = "هوية المنتج",
                    passed = null,
                    detail = "اسم المنتج غير مكتمل في الهدف أو قاعدة الثغرة."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 15)
        }

        if (targetProduct != ruleProduct) {
            val isSimilar = targetProduct.contains(ruleProduct) || ruleProduct.contains(targetProduct)
            if (isSimilar) {
                steps.add(
                    EvaluationStep(
                        title = "هوية المنتج",
                        passed = null,
                        detail = "تشابه جزئي فقط ('$targetProduct' مقابل '$ruleProduct') — لا يُعد دليلاً كافياً وفق السياسة المحافظة."
                    )
                )
                return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 30)
            } else {
                steps.add(
                    EvaluationStep(
                        title = "هوية المنتج",
                        passed = false,
                        detail = "المنتج مختلف ('$targetProduct' != '$ruleProduct')."
                    )
                )
                return buildResult(CveVerdict.NO_MATCH, 95)
            }
        }

        steps.add(
            EvaluationStep(
                title = "هوية المنتج",
                passed = true,
                detail = "تطابق تام لاسم المنتج '$targetProduct'."
            )
        )

        // Step 2: Vendor Identity verification
        val vendorVerified: Boolean? = when {
            ruleVendor.isBlank() || targetVendor.isBlank() -> {
                steps.add(
                    EvaluationStep(
                        title = "هوية المورّد",
                        passed = null,
                        detail = "المورّد مفقود في الهدف أو القاعدة؛ قد يتشابه منتجان من مورّدين مختلفين."
                    )
                )
                null
            }
            targetVendor == ruleVendor -> {
                steps.add(
                    EvaluationStep(
                        title = "هوية المورّد",
                        passed = true,
                        detail = "تطابق تام للمورّد '$targetVendor'."
                    )
                )
                true
            }
            else -> {
                steps.add(
                    EvaluationStep(
                        title = "هوية المورّد",
                        passed = false,
                        detail = "تعارض المورّد ('$targetVendor' != '$ruleVendor')."
                    )
                )
                false
            }
        }

        if (vendorVerified == false) {
            return buildResult(CveVerdict.NO_MATCH, 92)
        }

        // Step 3: Version check
        if (targetVersion.isBlank()) {
            steps.add(
                EvaluationStep(
                    title = "فحص الإصدار",
                    passed = null,
                    detail = "لا يوجد إصدار محدد للهدف؛ لا يمكن الجزم بالتأثر."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, if (vendorVerified == true) 45 else 30)
        }

        val parsedTargetVersion = VersionComparator.parse(targetVersion)
        if (parsedTargetVersion == null) {
            steps.add(
                EvaluationStep(
                    title = "تحليل صيغة الإصدار",
                    passed = null,
                    detail = "صيغة الإصدار '$targetVersion' غير قياسية ولا تسمح بمقارنة رقمية موثوقة."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 35)
        }

        if (parsedTargetVersion.isPreRelease) {
            steps.add(
                EvaluationStep(
                    title = "تصنيف الإصدار المسبق",
                    passed = null,
                    detail = "الإصدار '$targetVersion' نسخة تجريبية/مسبقة (pre-release)؛ يتم الترتيب قبل الإصدار المستقر المقابل مع الحذر في التفسير."
                )
            )
        }

        val exactNorm = rule.exactVersion?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }
        val startInc = rule.versionStartIncluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }
        val startExc = rule.versionStartExcluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }
        val endInc = rule.versionEndIncluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }
        val endExc = rule.versionEndExcluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }

        val hasExact = exactNorm != null
        val hasBounds = listOf(startInc, startExc, endInc, endExc).any { it != null }

        if (!hasExact && !hasBounds) {
            steps.add(
                EvaluationStep(
                    title = "نطاق الإصدارات المتأثرة",
                    passed = null,
                    detail = "القاعدة غير محددة الحدود (* أو فارغة)؛ يُرفض التطابق التلقائي لمنع الإنذارات الكاذبة."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 35)
        }

        if (hasBounds && startInc == null && startExc == null) {
            steps.add(
                EvaluationStep(
                    title = "الحد الأدنى للنطاق",
                    passed = null,
                    detail = "الحد الأدنى مفتوح (غير محدد)؛ المقارنة تعتمد على الحد الأقصى فقط."
                )
            )
        }

        var inside = true
        var indeterminate = false

        if (hasExact) {
            val cmp = VersionComparator.compare(targetVersion, exactNorm!!)
            if (cmp == null) {
                indeterminate = true
                steps.add(EvaluationStep("مقارنة الإصدار المطابق", null, "تعذر تحليل الإصدار المرجعي '$exactNorm'."))
            } else if (cmp == 0) {
                steps.add(EvaluationStep("مقارنة الإصدار المطابق", true, "الإصدار $targetVersion يطابق الإصدار المتأثر $exactNorm."))
            } else {
                inside = false
                steps.add(EvaluationStep("مقارنة الإصدار المطابق", false, "الإصدار $targetVersion لا يساوي $exactNorm."))
            }
        }

        if (inside && !indeterminate && startInc != null) {
            val cmp = VersionComparator.compare(targetVersion, startInc)
            if (cmp == null) {
                indeterminate = true
                steps.add(EvaluationStep("الحد الأدنى (>=)", null, "تعذر مقارنة $targetVersion مع $startInc."))
            } else if (cmp < 0) {
                inside = false
                steps.add(EvaluationStep("الحد الأدنى (>=)", false, "$targetVersion أقدم من الحد الأدنى $startInc."))
            } else {
                steps.add(EvaluationStep("الحد الأدنى (>=)", true, "$targetVersion >= $startInc."))
            }
        }

        if (inside && !indeterminate && startExc != null) {
            val cmp = VersionComparator.compare(targetVersion, startExc)
            if (cmp == null) {
                indeterminate = true
                steps.add(EvaluationStep("الحد الأدنى (>)", null, "تعذر مقارنة $targetVersion مع $startExc."))
            } else if (cmp <= 0) {
                inside = false
                steps.add(EvaluationStep("الحد الأدنى (>)", false, "$targetVersion ليس أحدث من $startExc."))
            } else {
                steps.add(EvaluationStep("الحد الأدنى (>)", true, "$targetVersion > $startExc."))
            }
        }

        if (inside && !indeterminate && endInc != null) {
            val cmp = VersionComparator.compare(targetVersion, endInc)
            if (cmp == null) {
                indeterminate = true
                steps.add(EvaluationStep("الحد الأقصى (<=)", null, "تعذر مقارنة $targetVersion مع $endInc."))
            } else if (cmp > 0) {
                inside = false
                steps.add(EvaluationStep("الحد الأقصى (<=)", false, "$targetVersion أحدث من الحد الأقصى المتأثر $endInc."))
            } else {
                steps.add(EvaluationStep("الحد الأقصى (<=)", true, "$targetVersion <= $endInc."))
            }
        }

        if (inside && !indeterminate && endExc != null) {
            val cmp = VersionComparator.compare(targetVersion, endExc)
            if (cmp == null) {
                indeterminate = true
                steps.add(EvaluationStep("الحد الأقصى (<)", null, "تعذر مقارنة $targetVersion مع $endExc."))
            } else if (cmp >= 0) {
                inside = false
                steps.add(EvaluationStep("الحد الأقصى (<)", false, "$targetVersion يبلغ أو يتجاوز الإصدار المصحّح $endExc."))
            } else {
                steps.add(EvaluationStep("الحد الأقصى (<)", true, "$targetVersion < $endExc."))
            }
        }

        if (indeterminate) {
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 40)
        }

        if (!inside) {
            return buildResult(CveVerdict.NO_MATCH, if (vendorVerified == true) 94 else 82)
        }

        // If distro backport suffix is present, stay conservative!
        if (parsedTargetVersion.hasDistroSuffix) {
            val suffixLabel = parsedTargetVersion.distroSuffixMatch.ifBlank { "distro" }
            steps.add(
                EvaluationStep(
                    title = "تحقق ترقيعات التوزيعة",
                    passed = null,
                    detail = "تم رصد لاحقة توزيعة ($suffixLabel) قد تحتوي ترقيعاً خلفياً (backport)؛ النتيجة تبقى للمراجعة لمنع الإنذارات الكاذبة."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 58)
        }

        if (vendorVerified != true) {
            steps.add(
                EvaluationStep(
                    title = "قرار المحرك المحافظ",
                    passed = null,
                    detail = "تطابق المنتج والإصدار لكن المورّد غير مؤكد؛ يُمنع الترقية إلى تطابق موثوق."
                )
            )
            return buildResult(CveVerdict.INSUFFICIENT_EVIDENCE, 62)
        }

        if (rule.cvssScore != null) {
            steps.add(
                EvaluationStep(
                    title = "ربط درجة CVSS",
                    passed = true,
                    detail = "CVSS ${"%.1f".format(java.util.Locale.US, rule.cvssScore)} ($resolvedSeverity)" +
                        if (rule.cvssVector.isNotBlank()) " · ${rule.cvssVector}" else ""
                )
            )
        }

        return buildResult(CveVerdict.MATCH, 96)
    }

    /**
     * Three-valued Kleene logic evaluator for complex NVD CPE applicability trees (AND / OR / negate).
     */
    fun evaluateNode(targets: List<TargetIdentity>, node: CpeApplicabilityNode): CveVerdict {
        val childVerdicts = mutableListOf<CveVerdict>()

        node.rules.forEach { rule ->
            val bestForRule = if (targets.isEmpty()) {
                CveVerdict.INSUFFICIENT_EVIDENCE
            } else {
                val perTarget = targets.map { evaluate(it, rule).verdict }
                when {
                    CveVerdict.MATCH in perTarget -> CveVerdict.MATCH
                    perTarget.all { it == CveVerdict.NO_MATCH } -> CveVerdict.NO_MATCH
                    else -> CveVerdict.INSUFFICIENT_EVIDENCE
                }
            }
            childVerdicts.add(bestForRule)
        }

        node.children.forEach { child ->
            childVerdicts.add(evaluateNode(targets, child))
        }

        if (childVerdicts.isEmpty()) return CveVerdict.INSUFFICIENT_EVIDENCE

        val combined = when (node.operator) {
            MatchOperator.AND -> when {
                CveVerdict.NO_MATCH in childVerdicts -> CveVerdict.NO_MATCH
                childVerdicts.all { it == CveVerdict.MATCH } -> CveVerdict.MATCH
                else -> CveVerdict.INSUFFICIENT_EVIDENCE
            }
            MatchOperator.OR -> when {
                CveVerdict.MATCH in childVerdicts -> CveVerdict.MATCH
                childVerdicts.all { it == CveVerdict.NO_MATCH } -> CveVerdict.NO_MATCH
                else -> CveVerdict.INSUFFICIENT_EVIDENCE
            }
        }

        return if (!node.negate) {
            combined
        } else {
            when (combined) {
                CveVerdict.MATCH -> CveVerdict.NO_MATCH
                CveVerdict.NO_MATCH -> CveVerdict.MATCH
                CveVerdict.INSUFFICIENT_EVIDENCE -> CveVerdict.INSUFFICIENT_EVIDENCE
            }
        }
    }

    fun describeRange(rule: AffectedRangeRule): String {
        val parts = mutableListOf<String>()
        rule.exactVersion?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }?.let { parts.add("= $it") }
        rule.versionStartIncluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }?.let { parts.add(">= $it") }
        rule.versionStartExcluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }?.let { parts.add("> $it") }
        rule.versionEndIncluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }?.let { parts.add("<= $it") }
        rule.versionEndExcluding?.let { CpeParser.normalizeVersionToken(it) }?.takeIf { it.isNotBlank() }?.let { parts.add("< $it") }
        return if (parts.isEmpty()) "غير محدد (*)" else parts.joinToString(" & ")
    }
}
