package com.example.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowForward
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.data.local.AssetEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.evidence.UnifiedAnalysisSummary
import com.example.domain.network.NetworkSnapshot
import com.example.domain.risk.RiskPostureReport
import com.example.domain.scanner.MultiStageScanState
import com.example.domain.tools.ToolHealthChecker
import com.example.ui.CyberTab
import com.example.ui.components.CyberCard
import com.example.ui.components.MetricTile
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CardSurface
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.VoidBlack

@Composable
fun DashboardScreen(
    assets: List<AssetEntity>,
    evidenceItems: List<EvidenceEntity>,
    reports: List<SecurityReportEntity>,
    unifiedSummary: UnifiedAnalysisSummary,
    networkSnapshot: NetworkSnapshot,
    scanState: MultiStageScanState,
    riskReport: RiskPostureReport,
    onNavigate: (CyberTab) -> Unit,
    modifier: Modifier = Modifier
) {
    val postureColor = when {
        riskReport.score >= 80 -> EmeraldSoft
        riskReport.score >= 55 -> AmberSoft
        else -> CrimsonSoft
    }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Hero Header Card
            item {
                Surface(
                    shape = RoundedCornerShape(20.dp),
                    color = AbyssSurface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Box(modifier = Modifier.fillMaxWidth().height(178.dp)) {
                        Image(
                            painter = painterResource(id = R.drawable.img_cyber_lab_hero),
                            contentDescription = stringResource(R.string.cd_hero_banner),
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize()
                        )
                        Box(
                            modifier = Modifier
                                .fillMaxSize()
                                .background(
                                    Brush.verticalGradient(
                                        colors = listOf(
                                            VoidBlack.copy(alpha = 0.25f),
                                            VoidBlack.copy(alpha = 0.72f),
                                            AbyssSurface.copy(alpha = 0.96f)
                                        )
                                    )
                                )
                        )
                        Column(
                            modifier = Modifier
                                .fillMaxSize()
                                .padding(18.dp),
                            verticalArrangement = Arrangement.SpaceBetween
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                StatusPill(
                                    label = stringResource(R.string.offline_badge),
                                    color = EmeraldSoft,
                                    containerColor = EmeraldContainer.copy(alpha = 0.9f)
                                )
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = CardSurface.copy(alpha = 0.8f)
                                ) {
                                    Row(
                                        modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Icon(
                                            imageVector = Icons.Outlined.Radar,
                                            contentDescription = null,
                                            tint = CyanPulse,
                                            modifier = Modifier.size(13.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = "Kotlin Native",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = CyanPulse
                                        )
                                    }
                                }
                            }
                            Column {
                                Text(
                                    text = "CYBER LAB",
                                    style = MaterialTheme.typography.displaySmall,
                                    color = TextPrimary,
                                    fontWeight = FontWeight.Bold
                                )
                                Text(
                                    text = "منصة فحص أمني متعددة المراحل · منافذ TCP · ويب · TLS · DNS · مخاطر",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = TextSecondary
                                )
                            }
                        }
                    }
                }
            }

            // Security Posture & Multi-Stage Scan Card
            item {
                CyberCard(
                    borderColor = postureColor.copy(alpha = 0.4f),
                    onClick = { onNavigate(CyberTab.RISK) }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("مؤشر الوضع الأمني", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                            Text(
                                text = if (scanState.target.isNotBlank()) "آخر هدف: ${scanState.target}" else "لم يُنفّذ فحص بعد",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                        }
                        StatusPill(
                            label = riskReport.riskLevelLabelAr,
                            color = postureColor,
                            containerColor = when {
                                riskReport.score >= 80 -> EmeraldContainer
                                riskReport.score >= 55 -> AmberContainer
                                else -> CrimsonContainer
                            }
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Bottom
                    ) {
                        Text(
                            text = "${riskReport.score} / 100",
                            style = MaterialTheme.typography.headlineMedium,
                            color = postureColor,
                            fontWeight = FontWeight.Bold
                        )
                        Text(
                            text = "${riskReport.findings.size} ملاحظة مرصودة",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    LinearProgressIndicator(
                        progress = { riskReport.score / 100f },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp)
                            .clip(RoundedCornerShape(6.dp)),
                        color = postureColor,
                        trackColor = AbyssSurface
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = { onNavigate(CyberTab.SCANNER) },
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dashboard_start_scan_button"),
                            colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(Icons.Outlined.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("بدء الفحص", style = MaterialTheme.typography.labelLarge)
                        }
                        FilledTonalButton(
                            onClick = { onNavigate(CyberTab.RISK) },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = CyanContainer,
                                contentColor = CyanPulse
                            ),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("عرض المخاطر", style = MaterialTheme.typography.labelLarge)
                            Spacer(modifier = Modifier.width(6.dp))
                            Icon(Icons.AutoMirrored.Outlined.ArrowForward, contentDescription = null, modifier = Modifier.size(16.dp))
                        }
                    }
                }
            }

            // Metrics Grid (2x2)
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        MetricTile(
                            label = "الأصول المصرّح بها",
                            value = assets.size.toString(),
                            accent = CyanPulse,
                            icon = Icons.Outlined.Dns,
                            modifier = Modifier.weight(1f)
                        )
                        MetricTile(
                            label = "الأدلة التقنية",
                            value = evidenceItems.size.toString(),
                            accent = TealSecondary,
                            icon = Icons.Outlined.Hub,
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        MetricTile(
                            label = "ملاحظات المخاطر",
                            value = riskReport.findings.size.toString(),
                            accent = if (riskReport.criticalCount > 0) CrimsonSoft else AmberSoft,
                            icon = Icons.Outlined.Security,
                            modifier = Modifier.weight(1f)
                        )
                        MetricTile(
                            label = "التقارير المحفوظة",
                            value = reports.size.toString(),
                            accent = EmeraldSoft,
                            icon = Icons.Outlined.Assessment,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            // Active Analyzers Matrix (Real Runtime Health Check)
            item {
                val engineStatuses = remember(networkSnapshot.isConnected) {
                    ToolHealthChecker.checkAll(networkSnapshot.isConnected)
                }
                CyberCard {
                    SectionHeader(
                        title = "حالة المحركات الأمنية (Health Check)",
                        icon = Icons.Outlined.Memory,
                        subtitle = "${engineStatuses.count { it.available }}/${engineStatuses.size} جاهز · Kotlin Native"
                    )
                    Spacer(modifier = Modifier.height(12.dp))

                    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        engineStatuses.forEach { eng ->
                            val icon = when (eng.id) {
                                "tcp_scanner" -> Icons.Outlined.Lan
                                "host_discovery" -> Icons.Outlined.Radar
                                "udp_scanner" -> Icons.Outlined.Hub
                                "web_security" -> Icons.Outlined.Public
                                "tls_analyzer" -> Icons.Outlined.Lock
                                "dns_analyzer" -> Icons.Outlined.Dns
                                "audit_scheduler" -> Icons.Outlined.Assessment
                                else -> Icons.Outlined.Security
                            }
                            val targetTab = if (eng.id == "risk_engine") CyberTab.RISK else CyberTab.SCANNER
                            val extraDetail = if (eng.id == "risk_engine") {
                                "${eng.detail} · تعارضات: ${unifiedSummary.totalConflicts} · ثقة: ${unifiedSummary.averageConfidence}%"
                            } else {
                                "${eng.version} — ${eng.detail}"
                            }
                            EngineStatusRow(
                                name = eng.name,
                                detail = extraDetail,
                                status = if (eng.available) "جاهز" else "غير متاح",
                                isActive = eng.available,
                                icon = icon,
                                onClick = { onNavigate(targetTab) }
                            )
                        }
                    }
                }
            }

            // Quick Actions
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    QuickActionTile(
                        title = "فحص شامل",
                        icon = Icons.Outlined.Radar,
                        accent = CyanPulse,
                        onClick = { onNavigate(CyberTab.SCANNER) },
                        modifier = Modifier.weight(1f).testTag("quick_action_scan")
                    )
                    QuickActionTile(
                        title = "الأدلة",
                        icon = Icons.Outlined.Hub,
                        accent = TealSecondary,
                        onClick = { onNavigate(CyberTab.ASSETS) },
                        modifier = Modifier.weight(1f).testTag("quick_action_evidence")
                    )
                    QuickActionTile(
                        title = "التقارير",
                        icon = Icons.Outlined.Assessment,
                        accent = AmberSoft,
                        onClick = { onNavigate(CyberTab.REPORTS) },
                        modifier = Modifier.weight(1f).testTag("quick_action_report")
                    )
                }
            }
        }
    }
}

@Composable
private fun EngineStatusRow(
    name: String,
    detail: String,
    status: String,
    isActive: Boolean,
    icon: ImageVector,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(12.dp),
        color = AbyssSurface,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = if (isActive) Icons.Outlined.CheckCircle else Icons.Outlined.WarningAmber,
                    contentDescription = null,
                    tint = if (isActive) EmeraldSoft else AmberSoft,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(10.dp))
                Column {
                    Text(name, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                    Text(detail, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                }
            }
            Text(
                text = status,
                style = MaterialTheme.typography.labelMedium,
                color = if (isActive) EmeraldSoft else AmberSoft,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun QuickActionTile(
    title: String,
    icon: ImageVector,
    accent: Color,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        onClick = onClick,
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = CardSurface,
        border = androidx.compose.foundation.BorderStroke(1.dp, HairlineBorder)
    ) {
        Column(
            modifier = Modifier.padding(vertical = 14.dp, horizontal = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(imageVector = icon, contentDescription = title, tint = accent, modifier = Modifier.size(22.dp))
            Spacer(modifier = Modifier.height(6.dp))
            Text(title, style = MaterialTheme.typography.labelMedium, color = TextPrimary, maxLines = 1)
        }
    }
}
