package com.example.domain.cve

import kotlin.math.max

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
    val summary: String = ""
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
    val steps: List<EvaluationStep>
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
    private val versionPattern = Regex("""^v?(\d+(?:\.\d+)*)(?:([a-zA-Z]+)(\d*))?(?:[-+_~.].*)?$""")

    data class ParsedVersion(
        val segments: List<Int>,
        val stageRank: Int, // -3 alpha, -2 beta, -1 rc, 0 release, 1 patch (pN)
        val stageNumber: Int,
        val hasDistroSuffix: Boolean
    )

    fun parse(raw: String): ParsedVersion? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val match = versionPattern.matchEntire(trimmed) ?: return null
        val segments = match.groupValues[1].split('.').mapNotNull { it.toIntOrNull() }
        if (segments.isEmpty()) return null

        val stageText = match.groupValues[2].lowercase()
        val stageNum = match.groupValues[3].toIntOrNull() ?: 0
        val stageRank = when {
            stageText.isEmpty() -> 0
            stageText in listOf("a", "alpha") -> -3
            stageText in listOf("b", "beta") -> -2
            stageText in listOf("rc", "pre") -> -1
            stageText in listOf("p", "patch", "pl") -> 1
            else -> 0
        }
        val hasDistroSuffix = Regex("""ubuntu|debian|deb|el\d|fc\d|alpine|kali""", RegexOption.IGNORE_CASE)
            .containsMatchIn(trimmed)

        return ParsedVersion(segments, stageRank, stageNum, hasDistroSuffix)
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
        return left.stageNumber.compareTo(right.stageNumber)
    }
}

object CveEngineV2 {

    /**
     * Conservative identity + version evaluation.
     * Similarity between product names alone is NEVER treated as a vulnerability match.
     */
    fun evaluate(targetInput: TargetIdentity, rule: AffectedRangeRule): CveEvaluationResult {
        val steps = mutableListOf<EvaluationStep>()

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

        // Step 1: Product Identity (strict — no fuzzy matching as proof!)
        if (targetProduct.isBlank() || ruleProduct.isBlank()) {
            steps.add(
                EvaluationStep(
                    title = "هوية المنتج",
                    passed = null,
                    detail = "اسم المنتج غير مكتمل في الهدف أو قاعدة الثغرة."
                )
            )
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 15,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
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
                return CveEvaluationResult(
                    cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                    verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                    confidenceScore = 30,
                    severity = rule.severity.uppercase(),
                    targetNormalized = normalizedTarget,
                    ruleVendor = ruleVendor,
                    ruleProduct = ruleProduct,
                    versionRangeDescription = rangeDesc,
                    steps = steps
                )
            } else {
                steps.add(
                    EvaluationStep(
                        title = "هوية المنتج",
                        passed = false,
                        detail = "المنتج مختلف ('$targetProduct' != '$ruleProduct')."
                    )
                )
                return CveEvaluationResult(
                    cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                    verdict = CveVerdict.NO_MATCH,
                    confidenceScore = 95,
                    severity = rule.severity.uppercase(),
                    targetNormalized = normalizedTarget,
                    ruleVendor = ruleVendor,
                    ruleProduct = ruleProduct,
                    versionRangeDescription = rangeDesc,
                    steps = steps
                )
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
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.NO_MATCH,
                confidenceScore = 92,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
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
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = if (vendorVerified == true) 45 else 30,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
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
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 35,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        val hasExact = !rule.exactVersion.isNullOrBlank()
        val hasBounds = listOf(
            rule.versionStartIncluding,
            rule.versionStartExcluding,
            rule.versionEndIncluding,
            rule.versionEndExcluding
        ).any { !it.isNullOrBlank() }

        if (!hasExact && !hasBounds) {
            steps.add(
                EvaluationStep(
                    title = "نطاق الإصدارات المتأثرة",
                    passed = null,
                    detail = "القاعدة لا تحدد إصداراً دقيقاً أو حدود نطاق واضحة."
                )
            )
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 35,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        var inside = true
        var indeterminate = false

        if (hasExact) {
            val cmp = VersionComparator.compare(targetVersion, rule.exactVersion!!)
            if (cmp == null) {
                indeterminate = true
                steps.add(
                    EvaluationStep(
                        title = "مقارنة الإصدار المطابق",
                        passed = null,
                        detail = "تعذر تحليل الإصدار المرجعي '${rule.exactVersion}'."
                    )
                )
            } else if (cmp == 0) {
                steps.add(
                    EvaluationStep(
                        title = "مقارنة الإصدار المطابق",
                        passed = true,
                        detail = "الإصدار $targetVersion يطابق الإصدار المتأثر ${rule.exactVersion}."
                    )
                )
            } else {
                inside = false
                steps.add(
                    EvaluationStep(
                        title = "مقارنة الإصدار المطابق",
                        passed = false,
                        detail = "الإصدار $targetVersion لا يساوي ${rule.exactVersion}."
                    )
                )
            }
        }

        if (inside && !indeterminate && hasBounds) {
            rule.versionStartIncluding?.takeIf { it.isNotBlank() }?.let { bound ->
                val cmp = VersionComparator.compare(targetVersion, bound)
                if (cmp == null) {
                    indeterminate = true
                    steps.add(EvaluationStep("الحد الأدنى (>=)", null, "تعذر مقارنة $targetVersion مع $bound."))
                } else if (cmp < 0) {
                    inside = false
                    steps.add(EvaluationStep("الحد الأدنى (>=)", false, "$targetVersion أقدم من الحد الأدنى $bound."))
                } else {
                    steps.add(EvaluationStep("الحد الأدنى (>=)", true, "$targetVersion >= $bound."))
                }
            }
        }

        if (inside && !indeterminate && hasBounds) {
            rule.versionStartExcluding?.takeIf { it.isNotBlank() }?.let { bound ->
                val cmp = VersionComparator.compare(targetVersion, bound)
                if (cmp == null) {
                    indeterminate = true
                    steps.add(EvaluationStep("الحد الأدنى (>)", null, "تعذر مقارنة $targetVersion مع $bound."))
                } else if (cmp <= 0) {
                    inside = false
                    steps.add(EvaluationStep("الحد الأدنى (>)", false, "$targetVersion ليس أحدث من $bound."))
                } else {
                    steps.add(EvaluationStep("الحد الأدنى (>)", true, "$targetVersion > $bound."))
                }
            }
        }

        if (inside && !indeterminate && hasBounds) {
            rule.versionEndIncluding?.takeIf { it.isNotBlank() }?.let { bound ->
                val cmp = VersionComparator.compare(targetVersion, bound)
                if (cmp == null) {
                    indeterminate = true
                    steps.add(EvaluationStep("الحد الأقصى (<=)", null, "تعذر مقارنة $targetVersion مع $bound."))
                } else if (cmp > 0) {
                    inside = false
                    steps.add(EvaluationStep("الحد الأقصى (<=)", false, "$targetVersion أحدث من الحد الأقصى المتأثر $bound."))
                } else {
                    steps.add(EvaluationStep("الحد الأقصى (<=)", true, "$targetVersion <= $bound."))
                }
            }
        }

        if (inside && !indeterminate && hasBounds) {
            rule.versionEndExcluding?.takeIf { it.isNotBlank() }?.let { bound ->
                val cmp = VersionComparator.compare(targetVersion, bound)
                if (cmp == null) {
                    indeterminate = true
                    steps.add(EvaluationStep("الحد الأقصى (<)", null, "تعذر مقارنة $targetVersion مع $bound."))
                } else if (cmp >= 0) {
                    inside = false
                    steps.add(EvaluationStep("الحد الأقصى (<)", false, "$targetVersion يبلغ أو يتجاوز الإصدار المصحّح $bound."))
                } else {
                    steps.add(EvaluationStep("الحد الأقصى (<)", true, "$targetVersion < $bound."))
                }
            }
        }

        if (indeterminate) {
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 40,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        if (!inside) {
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.NO_MATCH,
                confidenceScore = if (vendorVerified == true) 94 else 82,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        // If distro backport suffix is present, stay conservative!
        if (parsedTargetVersion.hasDistroSuffix) {
            steps.add(
                EvaluationStep(
                    title = "تحقق ترقيعات التوزيعة",
                    passed = null,
                    detail = "تم رصد لاحقة توزيعة (مثل ubuntu/debian) قد تحتوي ترقيعاً خلفياً؛ النتيجة تحتاج تحققاً إضافياً."
                )
            )
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 58,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        if (vendorVerified != true) {
            steps.add(
                EvaluationStep(
                    title = "قرار المحرك المحافظ",
                    passed = null,
                    detail = "تطابق المنتج والإصدار لكن المورّد غير مؤكد؛ يُمنع الترقية إلى تطابق موثوق."
                )
            )
            return CveEvaluationResult(
                cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
                verdict = CveVerdict.INSUFFICIENT_EVIDENCE,
                confidenceScore = 62,
                severity = rule.severity.uppercase(),
                targetNormalized = normalizedTarget,
                ruleVendor = ruleVendor,
                ruleProduct = ruleProduct,
                versionRangeDescription = rangeDesc,
                steps = steps
            )
        }

        return CveEvaluationResult(
            cveId = rule.cveId.ifBlank { "RULE-UNSPECIFIED" },
            verdict = CveVerdict.MATCH,
            confidenceScore = 96,
            severity = rule.severity.uppercase(),
            targetNormalized = normalizedTarget,
            ruleVendor = ruleVendor,
            ruleProduct = ruleProduct,
            versionRangeDescription = rangeDesc,
            steps = steps
        )
    }

    fun describeRange(rule: AffectedRangeRule): String {
        val parts = mutableListOf<String>()
        rule.exactVersion?.takeIf { it.isNotBlank() }?.let { parts.add("= $it") }
        rule.versionStartIncluding?.takeIf { it.isNotBlank() }?.let { parts.add(">= $it") }
        rule.versionStartExcluding?.takeIf { it.isNotBlank() }?.let { parts.add("> $it") }
        rule.versionEndIncluding?.takeIf { it.isNotBlank() }?.let { parts.add("<= $it") }
        rule.versionEndExcluding?.takeIf { it.isNotBlank() }?.let { parts.add("< $it") }
        return if (parts.isEmpty()) "غير محدد" else parts.joinToString(" & ")
    }
}
