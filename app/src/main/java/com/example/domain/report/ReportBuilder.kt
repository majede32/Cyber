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
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.evidence.UnifiedEvidenceEngine
import com.example.domain.risk.RiskPostureReport
import com.example.domain.scanner.MultiStageScanState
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
    val criticalDelta: Int,
    val highDelta: Int,
    val mediumDelta: Int
)

object ReportBuilder {

    /**
     * Generates an NVD-free security posture report from multi-stage scan findings,
     * risk assessment, assets, and correlated evidence.
     * Note: reuses existing Room columns (matchCount=critical, noMatchCount=high, insufficientCount=medium)
     * to keep local database compatibility without destructive migrations.
     */
    fun buildReport(
        title: String,
        scopeSummary: String,
        assets: List<AssetEntity>,
        evidence: List<EvidenceEntity>,
        scanState: MultiStageScanState,
        riskReport: RiskPostureReport
    ): SecurityReportEntity {
        val analysis = UnifiedEvidenceEngine.correlate(assets, evidence)
        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US)
        val nowStr = dateFormat.format(Date())
        val sourceLabel = if (scanState.target.isNotBlank()) {
            "فحص محلي متعدد المراحل · ${scanState.target} (${riskReport.score}/100)"
        } else {
            "تحليل الأدلة والمخاطر المحلي (${riskReport.score}/100)"
        }

        val executiveSummary = buildString {
            append("مؤشر الوضع الأمني: ${riskReport.score}/100 (${riskReport.riskLevelLabelAr}). ")
            append("تم رصد ${riskReport.findings.size} ملاحظة ")
            append("(${riskReport.criticalCount} حرجة، ${riskReport.highCount} عالية، ${riskReport.mediumCount} متوسطة) ")
            append("عبر ${assets.size} أصل و${evidence.size} دليل تقني ")
            append("(تعارضات الهوية: ${analysis.totalConflicts}).")
        }

        val markdown = buildString {
            appendLine("# ${title.trim().ifBlank { "تقرير CYBER LAB الأمني - $nowStr" }}")
            appendLine()
            appendLine("- **التاريخ:** $nowStr")
            appendLine("- **المحرك:** CYBER LAB (Kotlin Native — بدون NVD أو خوادم خارجية)")
            appendLine("- **مؤشر الوضع الأمني:** ${riskReport.score}/100 (${riskReport.riskLevelLabelAr})")
            if (scanState.target.isNotBlank()) {
                appendLine("- **آخر هدف مفحوص:** `${scanState.target}`")
            }
            if (scopeSummary.isNotBlank()) {
                appendLine("- **النطاق المصرّح به:** $scopeSummary")
            }
            appendLine()
            appendLine("## الملخص التنفيذي")
            appendLine(executiveSummary)
            appendLine()

            appendLine("## ملاحظات المخاطر والتوصيات (${riskReport.findings.size})")
            if (riskReport.findings.isEmpty()) {
                appendLine("_لا توجد ملاحظات مخاطر مسجلة._")
            } else {
                riskReport.findings.forEach { f ->
                    appendLine("### [${f.severity.labelAr}] ${f.title}")
                    appendLine("- **المصدر:** ${f.source}")
                    appendLine("- **الدليل:** `${f.evidenceDetail}`")
                    appendLine("- **التوصية:** ${f.remediation}")
                }
            }
            appendLine()

            scanState.portResult?.takeIf { it.error == null }?.let { ports ->
                appendLine("## المنافذ والخدمات المكتشفة (${ports.openFindings.size})")
                ports.openFindings.forEach { pf ->
                    appendLine("- `TCP/${pf.port}` **${pf.serviceName}** (${pf.latencyMs}ms)${if (pf.banner.isNotBlank()) " — `${pf.banner}`" else ""}")
                }
                appendLine()
            }

            scanState.tlsResult?.takeIf { it.error == null }?.let { tls ->
                appendLine("## تحليل TLS/SSL")
                appendLine("- **البروتوكول:** `${tls.protocol}` | **التشفير:** `${tls.cipherSuite}`")
                appendLine("- **الصلاحية:** ${tls.validFrom} → ${tls.validUntil} (متبقي ${tls.daysRemaining} يوماً)")
                tls.warnings.forEach { w -> appendLine("- ⚠ $w") }
                appendLine()
            }

            scanState.dnsResult?.takeIf { it.error == null }?.let { dns ->
                appendLine("## تحليل DNS")
                appendLine("- **A Records:** `${dns.aRecords.joinToString(", ").ifBlank { "-" }}`")
                appendLine("- **SPF:** ${if (dns.spfRecord.isNotBlank()) "متوفر" else "مفقود"} | **DMARC:** ${if (dns.dmarcRecord.isNotBlank()) "متوفر" else "مفقود"} | **DNSSEC:** ${dns.dnssecValidated}")
                dns.warnings.forEach { w -> appendLine("- ⚠ $w") }
                appendLine()
            }

            appendLine("## الأصول والأدلة (${assets.size} أصل · ${evidence.size} دليل)")
            if (analysis.correlations.isNotEmpty()) {
                analysis.correlations.forEach { corr ->
                    appendLine("- **${corr.asset.name}** — الأدلة: ${corr.linkedEvidenceCount} | الثقة: ${corr.overallConfidence}% | التعارضات: ${corr.conflicts.size}")
                    corr.conflicts.forEach { c -> appendLine("  - ⚠ $c") }
                }
            }
            if (evidence.isNotEmpty()) {
                appendLine()
                appendLine("### سجل الأدلة")
                evidence.forEach { e ->
                    appendLine("- **[${e.category}]** ${e.indicatorKey}: `${e.observedValue}` (${e.sourceEngine})")
                }
            }
        }

        return SecurityReportEntity(
            title = title.trim().ifBlank { "تقرير أمني محلي - $nowStr" },
            scopeSummary = scopeSummary.trim(),
            executiveSummary = executiveSummary,
            assetCount = assets.size,
            evidenceCount = evidence.size,
            matchCount = riskReport.criticalCount,
            noMatchCount = riskReport.highCount,
            insufficientCount = riskReport.mediumCount,
            nvdSourceLabel = sourceLabel,
            markdownBody = markdown
        )
    }

    fun compareReports(newer: SecurityReportEntity, older: SecurityReportEntity): ReportDiffSummary =
        ReportDiffSummary(
            newerTitle = newer.title,
            olderTitle = older.title,
            assetDelta = newer.assetCount - older.assetCount,
            evidenceDelta = newer.evidenceCount - older.evidenceCount,
            criticalDelta = newer.matchCount - older.matchCount,
            highDelta = newer.noMatchCount - older.noMatchCount,
            mediumDelta = newer.insufficientCount - older.insufficientCount
        )

    fun toJson(report: SecurityReportEntity): String {
        return buildString {
            appendLine("{")
            appendLine("  \"schema\": \"cyber_lab_posture_report_v3\",")
            appendLine("  \"title\": \"${escapeJson(report.title)}\",")
            appendLine("  \"scope\": \"${escapeJson(report.scopeSummary)}\",")
            appendLine("  \"createdAt\": ${report.createdAt},")
            appendLine("  \"source\": \"${escapeJson(report.nvdSourceLabel)}\",")
            appendLine("  \"executiveSummary\": \"${escapeJson(report.executiveSummary)}\",")
            appendLine("  \"metrics\": {")
            appendLine("    \"assets\": ${report.assetCount},")
            appendLine("    \"evidence\": ${report.evidenceCount},")
            appendLine("    \"critical\": ${report.matchCount},")
            appendLine("    \"high\": ${report.noMatchCount},")
            appendLine("    \"medium\": ${report.insufficientCount}")
            appendLine("  },")
            appendLine("  \"markdownBody\": \"${escapeJson(report.markdownBody)}\"")
            append("}")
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
                .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 10px; margin: 18px 0; }
                .card { background: #0c1320; border: 1px solid #1e293b; border-radius: 10px; padding: 12px; text-align: center; }
                .num { font-size: 22px; font-weight: bold; }
                .crit { color: #f87171; }
                .high { color: #fbbf24; }
                .med { color: #22d3ee; }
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
                  <div class="card"><div class="num crit">${report.matchCount}</div><div>حرجة</div></div>
                  <div class="card"><div class="num high">${report.noMatchCount}</div><div>عالية</div></div>
                  <div class="card"><div class="num med">${report.insufficientCount}</div><div>متوسطة</div></div>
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
                val pageWidth = 595
                val pageHeight = 842
                val margin = 36f
                val contentWidth = (pageWidth - margin * 2).toInt()

                val titlePaint = TextPaint(Paint.ANTI_ALIAS_FLAG).apply {
                    color = Color.rgb(15, 23, 42)
                    textSize = 11f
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

                    canvas.drawText("CYBER LAB Security Assessment — Page $pageIndex", margin, margin + 8f, titlePaint)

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

    private fun escapeHtml(input: String): String =
        input.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;")
}
