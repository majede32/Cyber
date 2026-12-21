package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.risk.FindingClassification
import com.example.domain.risk.RiskPostureReport
import com.example.domain.risk.RiskSeverity
import com.example.ui.components.CyberCard
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.LtrTechText
import com.example.ui.components.RiskSeverityBadge
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun RiskScreen(
    riskReport: RiskPostureReport,
    onGoToScanner: () -> Unit,
    modifier: Modifier = Modifier
) {
    val scoreColor = when {
        riskReport.score >= 80 -> EmeraldSoft
        riskReport.score >= 55 -> AmberSoft
        else -> CrimsonSoft
    }
    var selectedClass by remember { mutableStateOf<FindingClassification?>(null) }
    val filteredFindings = remember(riskReport.findings, selectedClass) {
        if (selectedClass == null) riskReport.findings
        else riskReport.findings.filter { it.classification == selectedClass }
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Column {
                    Text(
                        text = "تحليل المخاطر والتوصيات",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "تقييم حتمي مبني على نتائج الفحص الفعلية والأدلة المترابطة وتعارضات الهوية.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            // Posture Score Card
            item {
                CyberCard(borderColor = scoreColor.copy(alpha = 0.45f)) {
                    SectionHeader(
                        title = "مؤشر الوضع الأمني",
                        icon = Icons.Outlined.Security,
                        subtitle = riskReport.riskLevelLabelAr
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Bottom
                    ) {
                        Text(
                            text = "${riskReport.score} / 100",
                            style = MaterialTheme.typography.displaySmall,
                            color = scoreColor,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${riskReport.findings.size} ملاحظة",
                            style = MaterialTheme.typography.labelLarge,
                            color = TextSecondary
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    LinearProgressIndicator(
                        progress = { riskReport.score / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(8.dp)
                            .clip(RoundedCornerShape(6.dp)),
                        color = scoreColor,
                        trackColor = AbyssSurface
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill("حرجة: ${riskReport.criticalCount}", CrimsonSoft, CrimsonContainer, showDot = false, modifier = Modifier.weight(1f))
                        StatusPill("عالية: ${riskReport.highCount}", AmberSoft, AmberContainer, showDot = false, modifier = Modifier.weight(1f))
                        StatusPill("متوسطة: ${riskReport.mediumCount}", CyanPulse, CyanContainer, showDot = false, modifier = Modifier.weight(1f))
                    }
                    if (riskReport.scoreBreakdown.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "تفسير الدرجة (من 100): ${riskReport.scoreBreakdown.joinToString(" · ")}",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                    }
                }
            }

            if (riskReport.findings.isEmpty()) {
                item {
                    EmptyStatePanel(
                        icon = Icons.Outlined.Radar,
                        title = stringResource(R.string.empty_risk_title),
                        body = stringResource(R.string.empty_risk_body),
                        action = {
                            Button(
                                onClick = onGoToScanner,
                                colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark),
                                modifier = Modifier.testTag("risk_go_scanner_button")
                            ) {
                                Text("بدء الفحص الآن", style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    )
                }
            } else {
                item {
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = selectedClass == null,
                            onClick = { selectedClass = null },
                            label = { Text("الكل (${riskReport.findings.size})", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse)
                        )
                        FilterChip(
                            selected = selectedClass == FindingClassification.CONFIRMED_ISSUE,
                            onClick = { selectedClass = FindingClassification.CONFIRMED_ISSUE },
                            label = { Text("خلل مؤكّد (${riskReport.confirmedCount})", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CrimsonContainer, selectedLabelColor = CrimsonSoft)
                        )
                        FilterChip(
                            selected = selectedClass == FindingClassification.LIKELY_INDICATOR,
                            onClick = { selectedClass = FindingClassification.LIKELY_INDICATOR },
                            label = { Text("مؤشر محتمل (${riskReport.indicatorCount})", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = AmberContainer, selectedLabelColor = AmberSoft)
                        )
                        FilterChip(
                            selected = selectedClass == FindingClassification.INFORMATIONAL,
                            onClick = { selectedClass = FindingClassification.INFORMATIONAL },
                            label = { Text("معلومة فقط (${riskReport.infoOnlyCount})", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse)
                        )
                    }
                }
                items(filteredFindings, key = { it.id }) { finding ->
                    val border = when (finding.severity) {
                        RiskSeverity.CRITICAL -> CrimsonSoft.copy(alpha = 0.45f)
                        RiskSeverity.HIGH -> AmberSoft.copy(alpha = 0.45f)
                        else -> CyanPulse.copy(alpha = 0.25f)
                    }
                    val (classColor, classBg) = when (finding.classification) {
                        FindingClassification.CONFIRMED_ISSUE -> CrimsonSoft to CrimsonContainer
                        FindingClassification.LIKELY_INDICATOR -> AmberSoft to AmberContainer
                        FindingClassification.INFORMATIONAL -> CyanPulse to CyanContainer
                    }
                    CyberCard(borderColor = border) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = finding.title,
                                style = MaterialTheme.typography.titleMedium,
                                color = TextPrimary,
                                modifier = Modifier.weight(1f)
                            )
                            RiskSeverityBadge(severity = finding.severity)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            StatusPill(
                                label = finding.classification.labelAr,
                                color = classColor,
                                containerColor = classBg,
                                showDot = false
                            )
                            StatusPill(
                                label = "الثقة: ${finding.confidence}%",
                                color = if (finding.confidence >= 88) EmeraldSoft else CyanPulse,
                                containerColor = AbyssSurface,
                                showDot = false
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        LtrTechText(text = "${finding.source} · ${finding.evidenceDetail}", color = CyanPulse)
                        Spacer(modifier = Modifier.height(8.dp))
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = AbyssSurface,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(10.dp)
                            ) {
                                Text("التوصية:", style = MaterialTheme.typography.labelSmall, color = EmeraldSoft, fontWeight = FontWeight.Bold)
                                Text(finding.remediation, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                            }
                        }
                    }
                }
            }
        }
    }
}
