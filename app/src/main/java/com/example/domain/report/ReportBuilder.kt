package com.example.domain.report

import android.content.Context
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import android.net.Uri
import android.text.Layout
import android.text.StaticLayout
import android.text.TextPaint
import com.example.data.local.AssetEntity
import com.example.data.local.CveEvaluationEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.cve.CveVerdict
import com.example.domain.cve.RiskScorer
import com.example.domain.evidence.UnifiedEvidenceEngine
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

data class ReportDiffSummary(
    val newerTitle: String,
    val olderTitle: String,
    val assetDelta: Int,
    val evidenceDelta: Int,
    val matchDelta: Int,
    val noMatchDelta: Int,
    val insufficientDelta: Int
)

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
        val analysis = UnifiedEvidenceEngine.correlate(assets, evidence)

        val nvdLabel = when (nvdState.status) {
            NvdConnectionStatus.READY -> "${nvdState.displayName ?: "NVD"} (${nvdState.schemaMode.labelAr} · قراءة فقط)"
            NvdConnectionStatus.SCHEMA_PARTIAL -> "${nvdState.displayName ?: "NVD"} (مخطط جزئي · ${nvdState.schemaMode.labelAr})"
            else -> "تقييم قواعد محلية (قاعدة NVD غير مربوطة)"
        }

        val executiveSummary = buildString {
            append("تم تحليل ${assets.size} أصل و${evidence.size} دليل تقني ")
            append("(تعارضات الهوية: ${analysis.totalConflicts}، متوسط الثقة: ${analysis.averageConfidence}%)، ")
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
            appendLine("- **الوضع:** تحليل محلي حتمي (Deterministic Rules — بدون نموذج لغوي سحابي)")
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

            appendLine("## تحليل ارتباط الأصول والأدلة (${analysis.correlations.size})")
            if (analysis.correlations.isEmpty()) {
                appendLine("_لا توجد أصول مرتبطة بأدلة بعد._")
            } else {
                analysis.correlations.forEach { corr ->
                    appendLine("- **${corr.asset.name}** — الهوية المحسومة: `${corr.resolvedVendor.ifBlank { "?" }}:${corr.resolvedProduct.ifBlank { "?" }}:${corr.resolvedVersion.ifBlank { "?" }}` | الثقة: ${corr.overallConfidence}% | الأدلة: ${corr.linkedEvidenceCount} | التعارضات: ${corr.conflicts.size}")
                    corr.conflicts.forEach { c -> appendLine("  - ⚠️ $c") }
                }
            }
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
                    val verdict = CveVerdict.fromCode(ev.verdict)
                    val (riskScore, riskLevel) = RiskScorer.compute(verdict, ev.severity, null, ev.confidenceScore)
                    appendLine("### ${ev.cveId} — ${verdict.labelAr} (`${ev.verdict}`)")
                    appendLine("- **الأصل:** ${ev.assetName.ifBlank { "تحليل مباشر" }}")
                    appendLine("- **الهدف:** `${ev.targetVendor.ifBlank { "?" }}:${ev.targetProduct.ifBlank { "?" }}:${ev.targetVersion.ifBlank { "?" }}`")
                    appendLine("- **النطاق المرجعي:** `${ev.versionRangeDesc}` | **الثقة:** ${ev.confidenceScore}% | **الشدة:** ${ev.severity} | **مؤشر المخاطر:** $riskScore/100 ($riskLevel)")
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
                    appendLine("- **[${e.category}]** ${e.indicatorKey}: `${e.observedValue}` (الأصل: ${e.assetLabel.ifBlank { "غير مرتبط" }} | المحرك: ${e.sourceEngine} | الثقة: ${e.confidence}%)")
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

    fun compareReports(newer: SecurityReportEntity, older: SecurityReportEntity): ReportDiffSummary =
        ReportDiffSummary(
            newerTitle = newer.title,
            olderTitle = older.title,
            assetDelta = newer.assetCount - older.assetCount,
            evidenceDelta = newer.evidenceCount - older.evidenceCount,
            matchDelta = newer.matchCount - older.matchCount,
            noMatchDelta = newer.noMatchCount - older.noMatchCount,
            insufficientDelta = newer.insufficientCount - older.insufficientCount
        )

    fun toJson(report: SecurityReportEntity): String {
        return buildString {
            appendLine("{")
            appendLine("  \"schema\": \"cyber_lab_report_v2\",")
            appendLine("  \"title\": \"${escapeJson(report.title)}\",")
            appendLine("  \"scope\": \"${escapeJson(report.scopeSummary)}\",")
            appendLine("  \"createdAt\": ${report.createdAt},")
            appendLine("  \"nvdSource\": \"${escapeJson(report.nvdSourceLabel)}\",")
            appendLine("  \"executiveSummary\": \"${escapeJson(report.executiveSummary)}\",")
            appendLine("  \"metrics\": {")
            appendLine("    \"assets\": ${report.assetCount},")
            appendLine("    \"evidence\": ${report.evidenceCount},")
            appendLine("    \"match\": ${report.matchCount},")
            appendLine("    \"noMatch\": ${report.noMatchCount},")
            appendLine("    \"insufficientEvidence\": ${report.insufficientCount}")
            appendLine("  },")
            appendLine("  \"markdownBody\": \"${escapeJson(report.markdownBody)}\",")
            appendLine("  \"notes\": [")
            appendLine("    \"Deterministic offline report generated by CYBER LAB.\"")
            appendLine("  ]")
            append("}")
        }
    }

    private fun escapeJson(input: String): String = buildString(input.length + 16) {
        for (ch in input) {
            when (ch) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\b' -> append("\\b")
                '\u000C' -> append("\\f")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (ch < ' ') append(String.format(Locale.US, "\\u%04x", ch.code)) else append(ch)
            }
        }
    }

    fun toHtml(report: SecurityReportEntity): String {
        val df = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val dateStr = df.format(Date(report.createdAt))
        val safeTitle = escapeHtml(report.title)
        val safeScope = escapeHtml(report.scopeSummary)
        val safeSummary = escapeHtml(report.executiveSummary)
        val safeSource = escapeHtml(report.nvdSourceLabel)
        val safeMarkdown = escapeHtml(report.markdownBody).replace("\n", "<br/>")

        return """
            <!DOCTYPE html>
            <html lang="ar" dir="rtl">
            <head>
              <meta charset="UTF-8"/>
              <meta name="viewport" content="width=device-width, initial-scale=1.0"/>
              <title>$safeTitle</title>
              <style>
                body { font-family: system-ui, -apple-system, sans-serif; background: #0a0f18; color: #e8eef7; margin: 0; padding: 24px; line-height: 1.7; }
                .container { max-width: 860px; margin: auto; background: #111926; border: 1px solid #243248; border-radius: 14px; padding: 24px; }
                h1 { margin-top: 0; color: #22d3ee; }
                .meta { color: #94a3b8; font-size: 14px; margin-bottom: 18px; }
                .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; margin: 18px 0; }
                .card { background: #0c1320; border: 1px solid #1e293b; border-radius: 10px; padding: 12px; text-align: center; }
                .num { font-size: 22px; font-weight: bold; }
                .match { color: #34d399; }
                .nomatch { color: #94a3b8; }
                .insuff { color: #fbbf24; }
                .body-box { background: #0c1320; border: 1px solid #1e293b; border-radius: 10px; padding: 16px; white-space: pre-wrap; font-size: 13px; color: #cbd5e1; }
                @media print { body { background: #fff; color: #111; } .container, .card, .body-box { background: #fff; border-color: #ccc; color: #111; } h1 { color: #0f172a; } }
              </style>
            </head>
            <body>
              <div class="container">
                <h1>$safeTitle</h1>
                <div class="meta">التاريخ: $dateStr · المصدر: $safeSource ${if (safeScope.isNotBlank()) "· النطاق: $safeScope" else ""}</div>
                <p>$safeSummary</p>
                <div class="cards">
                  <div class="card"><div class="num">${report.assetCount}</div><div>الأصول</div></div>
                  <div class="card"><div class="num">${report.evidenceCount}</div><div>الأدلة</div></div>
                  <div class="card"><div class="num match">${report.matchCount}</div><div>تطابق موثوق</div></div>
                  <div class="card"><div class="num nomatch">${report.noMatchCount}</div><div>غير مطابق</div></div>
                  <div class="card"><div class="num insuff">${report.insufficientCount}</div><div>أدلة غير كافية</div></div>
                </div>
                <div class="body-box">$safeMarkdown</div>
              </div>
            </body>
            </html>
        """.trimIndent()
    }

    suspend fun writeTextToUri(context: Context, uri: Uri, content: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                context.contentResolver.openOutputStream(uri)?.use { out ->
                    out.write(content.toByteArray(Charsets.UTF_8))
                    out.flush()
                } ?: error("تعذر فتح مسار الحفظ المحدد.")
            }
        }

    suspend fun writePdfToUri(context: Context, uri: Uri, report: SecurityReportEntity): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val pdf = PdfDocument()
                val pageWidth = 595 // A4 points
                val pageHeight = 842
                val margin = 36f
                val contentWidth = (pageWidth - margin * 2).toInt()

                val titlePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = Color.rgb(15, 23, 42)
                    textSize = 18f
                    isFakeBoldText = true
                }
                val bodyPaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = Color.rgb(30, 41, 59)
                    textSize = 10.5f
                }

                val fullText = buildString {
                    appendLine(report.title)
                    appendLine("—".repeat(32))
                    appendLine("Source: ${report.nvdSourceLabel}")
                    if (report.scopeSummary.isNotBlank()) appendLine("Scope: ${report.scopeSummary}")
                    appendLine("Summary: ${report.executiveSummary}")
                    appendLine()
                    appendLine(report.markdownBody)
                }

                val layout = StaticLayout.Builder.obtain(fullText, 0, fullText.length, bodyPaint, contentWidth)
                    .setAlignment(Layout.Alignment.ALIGN_NORMAL)
                    .setLineSpacing(2f, 1.15f)
                    .build()

                val usableHeight = (pageHeight - margin * 2 - 28f).toInt()
                var pageIndex = 1
                var startLine = 0

                while (startLine < layout.lineCount) {
                    val pageInfo = PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageIndex).create()
                    val page = pdf.startPage(pageInfo)
                    val canvas: Canvas = page.canvas

                    // Header bar
                    canvas.drawText("CYBER LAB Security Report — Page $pageIndex", margin, margin + 8f, titlePaint.apply { textSize = 11f })

                    val topY = layout.getLineTop(startLine)
                    var endLine = startLine
                    while (endLine < layout.lineCount && (layout.getLineBottom(endLine) - topY) <= usableHeight) {
                        endLine++
                    }
                    if (endLine == startLine) endLine++

                    canvas.save()
                    canvas.translate(margin, margin + 26f - topY)
                    canvas.clipRect(0f, topY.toFloat(), contentWidth.toFloat(), layout.getLineBottom(endLine - 1).toFloat())
                    layout.draw(canvas)
                    canvas.restore()

                    pdf.finishPage(page)
                    startLine = endLine
                    pageIndex++
                }

                context.contentResolver.openOutputStream(uri)?.use { out ->
                    pdf.writeTo(out)
                    out.flush()
                } ?: run {
                    pdf.close()
                    error("تعذر فتح مسار حفظ ملف PDF.")
                }
                pdf.close()
            }
        }

    private fun escapeHtml(input: String): String =
        input.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
}
