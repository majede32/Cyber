package com.example.domain.report

import com.example.data.local.AssetEntity
import com.example.data.local.CveEvaluationEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.cve.CveVerdict
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

object ReportBuilder {

    fun buildReport(
        title: String,
        scopeSummary: String,
        assets: List<AssetEntity>,
        evidence: List<EvidenceEntity>,
        evaluations: List<CveEvaluationEntity>,
        nvdState: NvdConnectionState
    ): SecurityReportEntity {
        val matchCount = evaluations.count { it.verdict == CveVerdict.MATCH.code }
        val noMatchCount = evaluations.count { it.verdict == CveVerdict.NO_MATCH.code }
        val insufficientCount = evaluations.count { it.verdict == CveVerdict.INSUFFICIENT_EVIDENCE.code }

        val nvdLabel = when (nvdState.status) {
            NvdConnectionStatus.READY -> "${nvdState.displayName ?: "NVD"} (قراءة فقط · SAF)"
            NvdConnectionStatus.SCHEMA_PARTIAL -> "${nvdState.displayName ?: "NVD"} (مخطط جزئي · SAF)"
            else -> "تقييم قواعد محلية (قاعدة NVD غير مربوطة)"
        }

        val executiveSummary = buildString {
            append("تم تحليل ${assets.size} أصل و${evidence.size} دليل تقني، ")
            append("وتسجيل ${evaluations.size} تقييم CVE V2 محافظ: ")
            append("$matchCount تطابق موثوق، ")
            append("$noMatchCount غير مطابق، ")
            append("$insufficientCount أدلة غير كافية.")
        }

        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val nowStr = dateFormat.format(Date())

        val markdown = buildString {
            appendLine("# $title")
            appendLine()
            appendLine("- **التاريخ:** $nowStr")
            appendLine("- **الوضع:** تحليل محلي بالكامل (دون سحابة أو Gemini)")
            appendLine("- **مصدر قاعدة NVD:** $nvdLabel")
            if (scopeSummary.isNotBlank()) {
                appendLine("- **النطاق المصرّح به:** $scopeSummary")
            }
            appendLine()
            appendLine("## الملخص التنفيذي")
            appendLine(executiveSummary)
            appendLine()
            appendLine("## فلسفة التقييم المحافظ (CVE V2)")
            appendLine("لا يُعد التشابه الجزئي بين أسماء المنتجات دليلاً على وجود ثغرة. جميع النتائج مصنفة إلى ثلاث حالات فقط: `MATCH` و`NO_MATCH` و`INSUFFICIENT_EVIDENCE`.")
            appendLine()

            appendLine("## الأصول المسجّلة (${assets.size})")
            if (assets.isEmpty()) {
                appendLine("_لا توجد أصول مسجّلة._")
            } else {
                assets.forEach { a ->
                    appendLine("- **${a.name}** (`${a.targetIdentifier}`) — النوع: ${a.assetType} | المورّد: `${a.vendor.ifBlank { "-" }}` | المنتج: `${a.product.ifBlank { "-" }}` | الإصدار: `${a.version.ifBlank { "-" }}`")
                }
            }
            appendLine()

            appendLine("## تقييمات CVE V2 (${evaluations.size})")
            if (evaluations.isEmpty()) {
                appendLine("_لا توجد تقييمات CVE محفوظة._")
            } else {
                evaluations.forEach { ev ->
                    val verdictAr = CveVerdict.fromCode(ev.verdict).labelAr
                    appendLine("### ${ev.cveId} — $verdictAr (`${ev.verdict}`)")
                    appendLine("- **الأصل:** ${ev.assetName.ifBlank { "تحليل مباشر" }}")
                    appendLine("- **الهدف:** `${ev.targetVendor.ifBlank { "?" }}:${ev.targetProduct.ifBlank { "?" }}:${ev.targetVersion.ifBlank { "?" }}`")
                    appendLine("- **النطاق المرجعي:** `${ev.versionRangeDesc}` | **الثقة:** ${ev.confidenceScore}% | **الشدة:** ${ev.severity}")
                    appendLine("- **المصدر:** ${ev.source}")
                    appendLine("```")
                    appendLine(ev.reasoningTrace)
                    appendLine("```")
                }
            }
            appendLine()

            appendLine("## الأدلة التقنية (${evidence.size})")
            if (evidence.isEmpty()) {
                appendLine("_لا توجد أدلة مسجّلة._")
            } else {
                evidence.forEach { e ->
                    appendLine("- **[${e.category}]** ${e.indicatorKey}: `${e.observedValue}` (الأصل: ${e.assetLabel.ifBlank { "غير مرتبط" }} | الثقة: ${e.confidence}%)")
                }
            }
        }

        return SecurityReportEntity(
            title = title.trim().ifBlank { "تقرير أمني محلي - $nowStr" },
            scopeSummary = scopeSummary.trim(),
            executiveSummary = executiveSummary,
            assetCount = assets.size,
            evidenceCount = evidence.size,
            matchCount = matchCount,
            noMatchCount = noMatchCount,
            insufficientCount = insufficientCount,
            nvdSourceLabel = nvdLabel,
            markdownBody = markdown
        )
    }
}
