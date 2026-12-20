package com.example.ui.screens

import android.content.Intent
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.CompareArrows
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.FileDownload
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.SecurityReportEntity
import com.example.domain.report.ReportBuilder
import com.example.ui.components.CyberCard
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.DeckSurface
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun ReportsScreen(
    reports: List<SecurityReportEntity>,
    onGenerateReport: (title: String, scope: String) -> Unit,
    onExportHtml: (Uri, SecurityReportEntity) -> Unit,
    onExportJson: (Uri, SecurityReportEntity) -> Unit,
    onExportPdf: (Uri, SecurityReportEntity) -> Unit,
    onDeleteReport: (Long) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var showCreateDialog by remember { mutableStateOf(false) }
    var activeReport by remember { mutableStateOf<SecurityReportEntity?>(null) }
    var pendingExportReport by remember { mutableStateOf<SecurityReportEntity?>(null) }
    val dateFormat = remember { SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.US) }

    val createHtmlLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/html")
    ) { uri ->
        val report = pendingExportReport
        if (uri != null && report != null) {
            onExportHtml(uri, report)
        }
    }

    val createJsonLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        val report = pendingExportReport
        if (uri != null && report != null) {
            onExportJson(uri, report)
        }
    }

    val createPdfLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/pdf")
    ) { uri ->
        val report = pendingExportReport
        if (uri != null && report != null) {
            onExportPdf(uri, report)
        }
    }

    fun safeFileSlug(title: String): String =
        title.trim().replace(Regex("[^a-zA-Z0-9_\\-]"), "_").ifBlank { "cyber_lab_report" }.take(36)

    fun shareReport(report: SecurityReportEntity) {
        val sendIntent = Intent().apply {
            action = Intent.ACTION_SEND
            putExtra(Intent.EXTRA_SUBJECT, report.title)
            putExtra(Intent.EXTRA_TEXT, report.markdownBody)
            type = "text/plain"
        }
        context.startActivity(Intent.createChooser(sendIntent, "مشاركة تقرير CYBER LAB"))
    }

    val diffSummary = remember(reports) {
        if (reports.size >= 2) ReportBuilder.compareReports(reports[0], reports[1]) else null
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 92.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Column {
                    Text(
                        text = "التقارير الأمنية المحلية",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "إنتاج وتصدير تقارير HTML وJSON وPDF عبر Android SAF مع مقارنة التغير بين آخر تقريرين.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            if (diffSummary != null) {
                item {
                    CyberCard(borderColor = CyanPulse.copy(alpha = 0.35f)) {
                        SectionHeader(
                            title = "مقارنة آخر تقريرين (Monitoring Diff)",
                            icon = Icons.Outlined.CompareArrows,
                            subtitle = "${diffSummary.newerTitle} مقابل ${diffSummary.olderTitle}"
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            StatusPill(
                                label = "أصول ${formatDelta(diffSummary.assetDelta)}",
                                color = CyanPulse,
                                containerColor = CyanContainer,
                                showDot = false,
                                modifier = Modifier.weight(1f)
                            )
                            StatusPill(
                                label = "حرجة ${formatDelta(diffSummary.criticalDelta)}",
                                color = if (diffSummary.criticalDelta > 0) CrimsonSoft else EmeraldSoft,
                                containerColor = if (diffSummary.criticalDelta > 0) CrimsonContainer else EmeraldContainer,
                                showDot = false,
                                modifier = Modifier.weight(1f)
                            )
                            StatusPill(
                                label = "عالية ${formatDelta(diffSummary.highDelta)}",
                                color = if (diffSummary.highDelta > 0) AmberSoft else SlateNoMatch,
                                containerColor = if (diffSummary.highDelta > 0) AmberContainer else SlateContainer,
                                showDot = false,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }

            if (reports.isEmpty()) {
                item {
                    EmptyStatePanel(
                        icon = Icons.Outlined.Assessment,
                        title = stringResource(R.string.empty_reports_title),
                        body = stringResource(R.string.empty_reports_body),
                        action = {
                            Button(
                                onClick = { showCreateDialog = true },
                                colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark),
                                modifier = Modifier.testTag("create_first_report_button")
                            ) {
                                Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("إنشاء تقرير الآن", style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    )
                }
            } else {
                items(reports, key = { it.id }) { report ->
                    CyberCard(onClick = { activeReport = report }) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(report.title, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                                Text(
                                    text = "${dateFormat.format(Date(report.createdAt))} · ${report.nvdSourceLabel}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            }
                            Row {
                                IconButton(
                                    onClick = { shareReport(report) },
                                    modifier = Modifier.testTag("share_report_${report.id}")
                                ) {
                                    Icon(Icons.Outlined.Share, contentDescription = stringResource(R.string.cd_share), tint = CyanPulse)
                                }
                                IconButton(
                                    onClick = { onDeleteReport(report.id) },
                                    modifier = Modifier.testTag("delete_report_${report.id}")
                                ) {
                                    Icon(Icons.Outlined.DeleteOutline, contentDescription = stringResource(R.string.cd_delete), tint = TextSecondary)
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(report.executiveSummary, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            StatusPill("${report.matchCount} حرجة", CrimsonSoft, CrimsonContainer, showDot = false)
                            StatusPill("${report.noMatchCount} عالية", AmberSoft, AmberContainer, showDot = false)
                            StatusPill("${report.insufficientCount} متوسطة", CyanPulse, CyanContainer, showDot = false)
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showCreateDialog = true },
            containerColor = CyanPulse,
            contentColor = OnCyanDark,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(18.dp)
                .testTag("create_report_fab")
        ) {
            Icon(Icons.Outlined.Add, contentDescription = stringResource(R.string.cd_add))
        }
    }

    if (showCreateDialog) {
        var title by remember { mutableStateOf("") }
        var scope by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showCreateDialog = false },
            containerColor = DeckSurface,
            title = { Text("إنشاء تقرير أمني محلي", color = TextPrimary) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    CyberTextField(title, { title = it }, "عنوان التقرير", "مراجعة أصول المختبر")
                    CyberTextField(scope, { scope = it }, "النطاق المصرّح به (اختياري)", "شبكة الاختبار الداخلية")
                    Text(
                        text = "سيتم تضمين جميع الأصول والأدلة وربطها وتحليل التعارضات ونتائج الفحص والمخاطر تلقائياً محلياً.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        onGenerateReport(title, scope)
                        showCreateDialog = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
                ) {
                    Text("توليد وحفظ")
                }
            },
            dismissButton = {
                TextButton(onClick = { showCreateDialog = false }) {
                    Text("إلغاء", color = TextSecondary)
                }
            }
        )
    }

    activeReport?.let { report ->
        AlertDialog(
            onDismissRequest = { activeReport = null },
            containerColor = DeckSurface,
            title = { Text(report.title, color = TextPrimary) },
            text = {
                Column(
                    modifier = Modifier.verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    StatusPill(report.nvdSourceLabel, CyanPulse, CyanContainer, showDot = false)
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        OutlinedButton(
                            onClick = {
                                pendingExportReport = report
                                createHtmlLauncher.launch("${safeFileSlug(report.title)}.html")
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("export_html_button")
                        ) {
                            Icon(Icons.Outlined.FileDownload, contentDescription = null, modifier = Modifier.size(15.dp), tint = CyanPulse)
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("HTML", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                        }
                        OutlinedButton(
                            onClick = {
                                pendingExportReport = report
                                createJsonLauncher.launch("${safeFileSlug(report.title)}.json")
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("export_json_button")
                        ) {
                            Icon(Icons.Outlined.FileDownload, contentDescription = null, modifier = Modifier.size(15.dp), tint = CyanPulse)
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("JSON", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                        }
                        OutlinedButton(
                            onClick = {
                                pendingExportReport = report
                                createPdfLauncher.launch("${safeFileSlug(report.title)}.pdf")
                            },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("export_pdf_button")
                        ) {
                            Icon(Icons.Outlined.FileDownload, contentDescription = null, modifier = Modifier.size(15.dp), tint = CyanPulse)
                            Spacer(modifier = Modifier.width(4.dp))
                            Text("PDF", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = AbyssSurface,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = report.markdownBody,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = { shareReport(report) },
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
                ) {
                    Icon(Icons.Outlined.Share, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("مشاركة")
                }
            },
            dismissButton = {
                TextButton(onClick = { activeReport = null }) {
                    Text("إغلاق", color = TextSecondary)
                }
            }
        )
    }
}

private fun formatDelta(delta: Int): String = when {
    delta > 0 -> "+$delta"
    else -> delta.toString()
}
