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
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.example.data.local.CveEvaluationEntity
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.domain.cve.CveVerdict
import com.example.domain.evidence.UnifiedAnalysisSummary
import com.example.domain.network.NetworkSnapshot
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import com.example.domain.nvd.formatBytes
import com.example.ui.CyberTab
import com.example.ui.components.CyberCard
import com.example.ui.components.LtrTechText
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
import com.example.ui.theme.EmeraldMatch
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.VoidBlack

@Composable
fun DashboardScreen(
    nvdState: NvdConnectionState,
    assets: List<AssetEntity>,
    evidenceItems: List<EvidenceEntity>,
    evaluations: List<CveEvaluationEntity>,
    reports: List<SecurityReportEntity>,
    unifiedSummary: UnifiedAnalysisSummary,
    networkSnapshot: NetworkSnapshot,
    onNavigate: (CyberTab) -> Unit,
    onPickNvdFile: () -> Unit,
    modifier: Modifier = Modifier
) {
    val matchCount = evaluations.count { it.verdict == CveVerdict.MATCH.code }
    val insufficientCount = evaluations.count { it.verdict == CveVerdict.INSUFFICIENT_EVIDENCE.code }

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
                                            imageVector = Icons.Outlined.Lock,
                                            contentDescription = null,
                                            tint = CyanPulse,
                                            modifier = Modifier.size(13.dp)
                                        )
                                        Spacer(modifier = Modifier.width(4.dp))
                                        Text(
                                            text = "SAF Read-Only",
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
                                    text = "محلل الأمن المحلي · جسر NVD عبر SAF ومحرك CVE V2 المحافظ",
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = TextSecondary
                                )
                            }
                        }
                    }
                }
            }

            // NVD SAF Primary Status Card
            item {
                val (statusLabel, pillColor, pillBg) = when (nvdState.status) {
                    NvdConnectionStatus.READY -> Triple("متصل · جاهز", EmeraldSoft, EmeraldContainer)
                    NvdConnectionStatus.SCHEMA_PARTIAL -> Triple("مخطط جزئي", AmberSoft, AmberContainer)
                    NvdConnectionStatus.CONNECTING -> Triple("جارٍ الفتح...", CyanPulse, CyanContainer)
                    NvdConnectionStatus.ERROR -> Triple("خطأ في الربط", CrimsonSoft, CrimsonContainer)
                    NvdConnectionStatus.UNLINKED -> Triple("غير مربوط", AmberSoft, AmberContainer)
                }

                CyberCard(
                    borderColor = pillColor.copy(alpha = 0.4f),
                    onClick = { onNavigate(CyberTab.NVD) }
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.weight(1f)
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(40.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(pillBg),
                                contentAlignment = Alignment.Center
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Storage,
                                    contentDescription = null,
                                    tint = pillColor,
                                    modifier = Modifier.size(22.dp)
                                )
                            }
                            Spacer(modifier = Modifier.width(12.dp))
                            Column {
                                Text(
                                    text = "قاعدة بيانات NVD المحلية",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = TextPrimary
                                )
                                val subtitle = when (nvdState.status) {
                                    NvdConnectionStatus.READY,
                                    NvdConnectionStatus.SCHEMA_PARTIAL ->
                                        "${nvdState.displayName ?: "cve_full_2026.db"} · ${formatBytes(nvdState.fileSizeBytes)}"
                                    NvdConnectionStatus.ERROR ->
                                        nvdState.errorCode ?: "SQLITE_OPEN_ERROR"
                                    else -> "افتح cve_full_2026.db عبر SAF دون نسخ"
                                }
                                Text(
                                    text = subtitle,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            }
                        }
                        StatusPill(label = statusLabel, color = pillColor, containerColor = pillBg)
                    }

                    if (nvdState.fdPath != null) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(AbyssSurface)
                                .padding(horizontal = 10.dp, vertical = 7.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "واصف الملف (نسخ = 0 بايت):",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                            LtrTechText(text = nvdState.fdPath, color = CyanPulse)
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        Button(
                            onClick = onPickNvdFile,
                            modifier = Modifier
                                .weight(1f)
                                .testTag("dashboard_pick_nvd_button"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyanPulse,
                                contentColor = OnCyanDark
                            ),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.FolderOpen,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = if (nvdState.status == NvdConnectionStatus.UNLINKED) "ربط القاعدة" else "تغيير الملف",
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                        FilledTonalButton(
                            onClick = { onNavigate(CyberTab.NVD) },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.filledTonalButtonColors(
                                containerColor = CyanContainer,
                                contentColor = CyanPulse
                            ),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text(text = "تشخيص SAF", style = MaterialTheme.typography.labelLarge)
                            Spacer(modifier = Modifier.width(6.dp))
                            Icon(
                                imageVector = Icons.AutoMirrored.Outlined.ArrowForward,
                                contentDescription = null,
                                modifier = Modifier.size(16.dp)
                            )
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
                            label = "تطابقات CVE موثوقة",
                            value = "$matchCount / ${evaluations.size}",
                            accent = if (matchCount > 0) EmeraldMatch else SlateNoMatch,
                            icon = Icons.Outlined.BugReport,
                            modifier = Modifier.weight(1f)
                        )
                        MetricTile(
                            label = "التقارير المحفوظة",
                            value = reports.size.toString(),
                            accent = AmberSoft,
                            icon = Icons.Outlined.Assessment,
                            modifier = Modifier.weight(1f)
                        )
                    }
                }
            }

            // Conservative CVE V2 Philosophy Banner
            item {
                CyberCard(borderColor = CyanPulse.copy(alpha = 0.25f)) {
                    SectionHeader(
                        title = "فلسفة الكشف المحافظ (CVE V2)",
                        icon = Icons.Outlined.Security,
                        subtitle = "تقليل الإنذارات الكاذبة دون افتراض التطابق"
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        StatusPill("تطابق موثوق", EmeraldSoft, EmeraldContainer, modifier = Modifier.weight(1f))
                        StatusPill("لا يوجد تطابق", SlateNoMatch, SlateContainer, modifier = Modifier.weight(1f))
                        StatusPill("أدلة غير كافية", AmberSoft, AmberContainer, modifier = Modifier.weight(1f))
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "التشابه الجزئي بين أسماء المنتجات لا يُعد دليلاً على وجود ثغرة. يتحقق المحرك من هوية المنتج والمورّد ونطاق الإصدارات قبل إصدار القرار.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    if (insufficientCount > 0) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = "لديك حالياً $insufficientCount تقييم بحالة «أدلة غير كافية» بانتظار استكمال رقم الإصدار أو المورّد.",
                            style = MaterialTheme.typography.bodySmall,
                            color = AmberSoft
                        )
                    }
                }
            }

            // Engines Health Matrix
            item {
                CyberCard {
                    SectionHeader(
                        title = "حالة المحركات المحلية",
                        icon = Icons.Outlined.Memory,
                        subtitle = "تشغيل مستقل داخل Android دون خوادم خارجية"
                    )
                    Spacer(modifier = Modifier.height(12.dp))

                    EngineStatusRow(
                        name = "جسر Android SAF / SQLite",
                        detail = if (nvdState.status == NvdConnectionStatus.READY || nvdState.status == NvdConnectionStatus.SCHEMA_PARTIAL) {
                            "${nvdState.schemaMode.labelAr} · فهارس: ${nvdState.totalIndexes} · FTS5: ${nvdState.fts5Tables.size}"
                        } else {
                            "فتح مباشر عبر ParcelFileDescriptor + دعم JOIN وCVSS"
                        },
                        status = if (nvdState.status == NvdConnectionStatus.READY) "جاهز" else "انتظار",
                        isActive = nvdState.status == NvdConnectionStatus.READY,
                        onClick = { onNavigate(CyberTab.NVD) }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    EngineStatusRow(
                        name = "محرك CVE V2 المحافظ",
                        detail = "CPE 2.2/2.3 · منطق AND/OR · CVSS ومؤشر المخاطر",
                        status = "نشط",
                        isActive = true,
                        onClick = { onNavigate(CyberTab.CVE) }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    EngineStatusRow(
                        name = "محرك ربط الأدلة (قواعد حتمية)",
                        detail = "تعارضات مرصودة: ${unifiedSummary.totalConflicts} · متوسط الثقة: ${unifiedSummary.averageConfidence}%",
                        status = "نشط",
                        isActive = true,
                        onClick = { onNavigate(CyberTab.ASSETS) }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    EngineStatusRow(
                        name = "فحص المنافذ وبصمة الويب",
                        detail = "Kotlin Sockets/HTTP/TLS (للأهداف المصرّح بها فقط) · ${networkSnapshot.transportLabel}",
                        status = if (networkSnapshot.isConnected) "متصل" else "غير متصل",
                        isActive = networkSnapshot.isConnected,
                        onClick = { onNavigate(CyberTab.ASSETS) }
                    )
                }
            }

            // Quick Actions
            item {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    QuickActionTile(
                        title = "تقييم CVE V2",
                        icon = Icons.Outlined.BugReport,
                        accent = CyanPulse,
                        onClick = { onNavigate(CyberTab.CVE) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("quick_action_cve")
                    )
                    QuickActionTile(
                        title = "تشخيص الشبكة",
                        icon = Icons.Outlined.Lan,
                        accent = TealSecondary,
                        onClick = { onNavigate(CyberTab.ASSETS) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("quick_action_network")
                    )
                    QuickActionTile(
                        title = "إنشاء تقرير",
                        icon = Icons.Outlined.Assessment,
                        accent = AmberSoft,
                        onClick = { onNavigate(CyberTab.REPORTS) },
                        modifier = Modifier
                            .weight(1f)
                            .testTag("quick_action_report")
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
                    Text(
                        text = name,
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary
                    )
                    Text(
                        text = detail,
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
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
            Icon(
                imageVector = icon,
                contentDescription = title,
                tint = accent,
                modifier = Modifier.size(22.dp)
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium,
                color = TextPrimary,
                maxLines = 1
            )
        }
    }
}
