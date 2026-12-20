package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.BorderStroke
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.HelpOutline
import androidx.compose.material.icons.outlined.HighlightOff
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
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
import com.example.data.local.AssetEntity
import com.example.data.local.CveEvaluationEntity
import com.example.domain.cve.CveEvaluationResult
import com.example.domain.cve.CveVerdict
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import com.example.ui.CveLabUiState
import com.example.ui.components.CyberCard
import com.example.ui.components.EmptyStatePanel
import com.example.ui.components.LtrTechText
import com.example.ui.components.SectionHeader
import com.example.ui.components.VerdictBadge
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CardSurface
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun CveEngineScreen(
    nvdState: NvdConnectionState,
    assets: List<AssetEntity>,
    evaluations: List<CveEvaluationEntity>,
    labState: CveLabUiState,
    onEvaluateManual: (
        asset: AssetEntity?,
        targetVendor: String,
        targetProduct: String,
        targetVersion: String,
        targetCpe: String,
        ruleCveId: String,
        ruleVendor: String,
        ruleProduct: String,
        exactVersion: String,
        startInc: String,
        startExc: String,
        endInc: String,
        endExc: String,
        severity: String
    ) -> Unit,
    onEvaluateAgainstNvd: (
        asset: AssetEntity?,
        targetVendor: String,
        targetProduct: String,
        targetVersion: String,
        targetCpe: String
    ) -> Unit,
    onDeleteEvaluation: (Long) -> Unit,
    onGoToNvd: () -> Unit,
    modifier: Modifier = Modifier
) {
    var modeIndex by remember { mutableIntStateOf(0) } // 0 = Manual Rule, 1 = NVD SQLite Lookup
    var selectedAsset by remember { mutableStateOf<AssetEntity?>(null) }

    var targetCpe by remember { mutableStateOf("") }
    var targetVendor by remember { mutableStateOf("") }
    var targetProduct by remember { mutableStateOf("") }
    var targetVersion by remember { mutableStateOf("") }

    var ruleCveId by remember { mutableStateOf("") }
    var ruleVendor by remember { mutableStateOf("") }
    var ruleProduct by remember { mutableStateOf("") }
    var exactVersion by remember { mutableStateOf("") }
    var startInc by remember { mutableStateOf("") }
    var startExc by remember { mutableStateOf("") }
    var endInc by remember { mutableStateOf("") }
    var endExc by remember { mutableStateOf("") }
    var severity by remember { mutableStateOf("HIGH") }

    val nvdReady = nvdState.status == NvdConnectionStatus.READY || nvdState.status == NvdConnectionStatus.SCHEMA_PARTIAL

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
            item {
                Column {
                    Text(
                        text = "محرك التقييم المحافظ CVE V2",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "مقارنة صارمة لهوية المورّد والمنتج ونطاق الإصدارات لمنع الإنذارات الكاذبة.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            // Mode switcher
            item {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    SegmentedButton(
                        selected = modeIndex == 0,
                        onClick = { modeIndex = 0 },
                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                        colors = SegmentedButtonDefaults.colors(
                            activeContainerColor = CyanContainer,
                            activeContentColor = CyanPulse,
                            inactiveContainerColor = CardSurface,
                            inactiveContentColor = TextSecondary
                        )
                    ) {
                        Text("تقييم قاعدة يدوية", style = MaterialTheme.typography.labelLarge)
                    }
                    SegmentedButton(
                        selected = modeIndex == 1,
                        onClick = { modeIndex = 1 },
                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                        colors = SegmentedButtonDefaults.colors(
                            activeContainerColor = CyanContainer,
                            activeContentColor = CyanPulse,
                            inactiveContainerColor = CardSurface,
                            inactiveContentColor = TextSecondary
                        )
                    ) {
                        Text("مطابقة قاعدة NVD", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }

            // Target identity form
            item {
                CyberCard {
                    SectionHeader(
                        title = "هوية الهدف المراد تقييمه",
                        icon = Icons.Outlined.BugReport,
                        subtitle = "اختر أصلاً محفوظاً أو أدخل البيانات يدوياً"
                    )

                    if (assets.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            assets.forEach { asset ->
                                FilterChip(
                                    selected = selectedAsset?.id == asset.id,
                                    onClick = {
                                        if (selectedAsset?.id == asset.id) {
                                            selectedAsset = null
                                        } else {
                                            selectedAsset = asset
                                            targetVendor = asset.vendor
                                            targetProduct = asset.product
                                            targetVersion = asset.version
                                            targetCpe = asset.cpeString
                                        }
                                    },
                                    label = { Text(asset.name, style = MaterialTheme.typography.labelMedium) },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = CyanContainer,
                                        selectedLabelColor = CyanPulse
                                    )
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    CyberTextField(
                        value = targetCpe,
                        onValueChange = { targetCpe = it },
                        label = "صيغة CPE (اختياري)",
                        placeholder = "cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*"
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        CyberTextField(
                            value = targetVendor,
                            onValueChange = { targetVendor = it },
                            label = "المورّد (Vendor)",
                            placeholder = "nginx / apache",
                            modifier = Modifier.weight(1f)
                        )
                        CyberTextField(
                            value = targetProduct,
                            onValueChange = { targetProduct = it },
                            label = "المنتج (Product)",
                            placeholder = "http_server",
                            modifier = Modifier.weight(1f)
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    CyberTextField(
                        value = targetVersion,
                        onValueChange = { targetVersion = it },
                        label = "الإصدار المرصود (Version)",
                        placeholder = "1.24.0"
                    )
                }
            }

            // Rule Form (Manual Mode) or NVD Status Notice (NVD Mode)
            if (modeIndex == 0) {
                item {
                    CyberCard {
                        Text(
                            text = "نطاق الثغرة المرجعي (مدخلات المحلل)",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CyberTextField(
                                value = ruleCveId,
                                onValueChange = { ruleCveId = it },
                                label = "معرّف CVE",
                                placeholder = "CVE-YYYY-NNNN",
                                modifier = Modifier.weight(1.3f)
                            )
                            CyberTextField(
                                value = severity,
                                onValueChange = { severity = it },
                                label = "الشدة",
                                placeholder = "HIGH",
                                modifier = Modifier.weight(0.7f)
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CyberTextField(
                                value = ruleVendor,
                                onValueChange = { ruleVendor = it },
                                label = "مورّد القاعدة",
                                placeholder = "vendor",
                                modifier = Modifier.weight(1f)
                            )
                            CyberTextField(
                                value = ruleProduct,
                                onValueChange = { ruleProduct = it },
                                label = "منتج القاعدة",
                                placeholder = "product",
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        CyberTextField(
                            value = exactVersion,
                            onValueChange = { exactVersion = it },
                            label = "إصدار مطابق تماماً (اختياري)",
                            placeholder = "مثال: 1.24.0"
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CyberTextField(
                                value = startInc,
                                onValueChange = { startInc = it },
                                label = "من (>=)",
                                placeholder = "1.0.0",
                                modifier = Modifier.weight(1f)
                            )
                            CyberTextField(
                                value = startExc,
                                onValueChange = { startExc = it },
                                label = "بعد (>)",
                                placeholder = "0.9.0",
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            CyberTextField(
                                value = endInc,
                                onValueChange = { endInc = it },
                                label = "إلى (<=)",
                                placeholder = "1.24.1",
                                modifier = Modifier.weight(1f)
                            )
                            CyberTextField(
                                value = endExc,
                                onValueChange = { endExc = it },
                                label = "قبل (<)",
                                placeholder = "1.25.0",
                                modifier = Modifier.weight(1f)
                            )
                        }
                        Spacer(modifier = Modifier.height(14.dp))
                        Button(
                            onClick = {
                                onEvaluateManual(
                                    selectedAsset,
                                    targetVendor,
                                    targetProduct,
                                    targetVersion,
                                    targetCpe,
                                    ruleCveId,
                                    ruleVendor,
                                    ruleProduct,
                                    exactVersion,
                                    startInc,
                                    startExc,
                                    endInc,
                                    endExc,
                                    severity
                                )
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("cve_evaluate_manual_button"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyanPulse,
                                contentColor = OnCyanDark
                            ),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Outlined.PlayArrow, contentDescription = null)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("تشغيل التقييم المحافظ", style = MaterialTheme.typography.labelLarge)
                        }
                    }
                }
            } else {
                item {
                    CyberCard(
                        borderColor = if (nvdReady) CyanPulse.copy(alpha = 0.4f) else AmberSoft.copy(alpha = 0.4f)
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Outlined.Storage,
                                contentDescription = null,
                                tint = if (nvdReady) EmeraldSoft else AmberSoft
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = if (nvdReady) "سيتم الاستعلام مباشرةً من قاعدة NVD المربوطة عبر SAF" else "قاعدة NVD غير مربوطة حالياً",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(
                            text = if (nvdReady) {
                                "يستخرج المحرك حتى 150 قاعدة تأثر (مخطط مترابط JOIN أو مسطّح) مع ربط CVSS ثم يطبق التقييم الثلاثي المحافظ ويرتب النتائج حسب المخاطر."
                            } else {
                                "اربط ملف cve_full_2026.db من شاشة قاعدة NVD لتفعيل المطابقة التلقائية المباشرة."
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                        Spacer(modifier = Modifier.height(12.dp))
                        if (nvdReady) {
                            Button(
                                onClick = {
                                    onEvaluateAgainstNvd(
                                        selectedAsset,
                                        targetVendor,
                                        targetProduct,
                                        targetVersion,
                                        targetCpe
                                    )
                                },
                                enabled = !labState.isEvaluating,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(48.dp)
                                    .testTag("cve_evaluate_nvd_button"),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = CyanPulse,
                                    contentColor = OnCyanDark
                                )
                            ) {
                                if (labState.isEvaluating) {
                                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = OnCyanDark, strokeWidth = 2.dp)
                                } else {
                                    Icon(Icons.Outlined.PlayArrow, contentDescription = null)
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text("استعلام وتقييم من NVD", style = MaterialTheme.typography.labelLarge)
                                }
                            }
                        } else {
                            Button(
                                onClick = onGoToNvd,
                                modifier = Modifier.fillMaxWidth().height(48.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = CyanContainer,
                                    contentColor = CyanPulse
                                )
                            ) {
                                Text("الانتقال إلى ربط قاعدة NVD", style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    }
                }
            }

            // Error notice if any
            if (!labState.lastError.isNullOrBlank()) {
                item {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = CrimsonContainer,
                        border = BorderStroke(1.dp, CrimsonSoft.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = labState.lastError,
                            style = MaterialTheme.typography.bodyMedium,
                            color = CrimsonSoft,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
            }

            // Latest Result Card with reasoning trace
            item {
                AnimatedVisibility(visible = labState.latestResult != null) {
                    labState.latestResult?.let { res ->
                        EvaluationResultTraceCard(res)
                    }
                }
            }

            // Persisted Evaluation History
            item {
                SectionHeader(
                    title = "سجل التقييمات المحفوظة (${evaluations.size})",
                    icon = Icons.Outlined.BugReport
                )
            }

            if (evaluations.isEmpty()) {
                item {
                    EmptyStatePanel(
                        icon = Icons.Outlined.BugReport,
                        title = stringResource(R.string.empty_evaluations_title),
                        body = stringResource(R.string.empty_evaluations_body)
                    )
                }
            } else {
                items(evaluations, key = { it.id }) { ev ->
                    val verdict = CveVerdict.fromCode(ev.verdict)
                    CyberCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            LtrTechText(text = ev.cveId, color = CyanPulse)
                            VerdictBadge(verdict = verdict)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                LtrTechText(
                                    text = "${ev.targetVendor.ifBlank { "?" }}:${ev.targetProduct.ifBlank { "?" }}:${ev.targetVersion.ifBlank { "?" }}",
                                    color = TextPrimary
                                )
                                Text(
                                    text = "النطاق: ${ev.versionRangeDesc} · الثقة: ${ev.confidenceScore}%",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                            }
                            IconButton(
                                onClick = { onDeleteEvaluation(ev.id) },
                                modifier = Modifier.testTag("delete_eval_${ev.id}")
                            ) {
                                Icon(
                                    Icons.Outlined.DeleteOutline,
                                    contentDescription = stringResource(R.string.cd_delete),
                                    tint = TextSecondary
                                )
                            }
                        }
                        if (ev.reasoningTrace.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = AbyssSurface,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = ev.reasoningTrace,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary,
                                    modifier = Modifier.padding(10.dp)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun EvaluationResultTraceCard(result: CveEvaluationResult) {
    val borderColor = when (result.verdict) {
        CveVerdict.MATCH -> EmeraldSoft.copy(alpha = 0.5f)
        CveVerdict.NO_MATCH -> SlateNoMatch.copy(alpha = 0.45f)
        CveVerdict.INSUFFICIENT_EVIDENCE -> AmberSoft.copy(alpha = 0.5f)
    }
    CyberCard(borderColor = borderColor) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text("نتيجة التقييم الأخيرة", style = MaterialTheme.typography.labelMedium, color = TextSecondary)
                LtrTechText(text = result.cveId, color = CyanPulse)
            }
            VerdictBadge(verdict = result.verdict)
        }
        Spacer(modifier = Modifier.height(8.dp))
        val cvssText = result.cvssScore?.let { " · CVSS ${String.format(java.util.Locale.US, "%.1f", it)}" }.orEmpty()
        Text(
            text = "المخاطر: ${result.riskScore}/100 (${result.riskLevel})$cvssText · الثقة: ${result.confidenceScore}%",
            style = MaterialTheme.typography.bodySmall,
            color = when (result.riskLevel) {
                "CRITICAL" -> CrimsonSoft
                "HIGH" -> AmberSoft
                else -> TextPrimary
            },
            fontWeight = FontWeight.Medium
        )
        Text(
            text = "الشدة: ${result.severity} · النطاق المرجعي: ${result.versionRangeDescription}",
            style = MaterialTheme.typography.bodySmall,
            color = TextSecondary
        )
        if (result.cvssVector.isNotBlank()) {
            Spacer(modifier = Modifier.height(4.dp))
            LtrTechText(text = result.cvssVector, color = CyanPulse)
        }
        Spacer(modifier = Modifier.height(10.dp))
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            result.steps.forEach { step ->
                val (icon, tint) = when (step.passed) {
                    true -> Icons.Outlined.CheckCircle to EmeraldSoft
                    false -> Icons.Outlined.HighlightOff to SlateNoMatch
                    null -> Icons.Outlined.HelpOutline to AmberSoft
                }
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(AbyssSurface)
                        .padding(10.dp),
                    verticalAlignment = Alignment.Top
                ) {
                    Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Column {
                        Text(step.title, style = MaterialTheme.typography.labelMedium, color = tint, fontWeight = FontWeight.Bold)
                        Text(step.detail, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                    }
                }
            }
        }
    }
}

@Composable
internal fun CyberTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String,
    modifier: Modifier = Modifier,
    singleLine: Boolean = true
) {
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text(label, style = MaterialTheme.typography.bodySmall) },
        placeholder = { Text(placeholder, style = MaterialTheme.typography.bodySmall, color = TextSecondary.copy(alpha = 0.6f)) },
        singleLine = singleLine,
        shape = RoundedCornerShape(10.dp),
        modifier = modifier.fillMaxWidth(),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = CyanPulse,
            unfocusedBorderColor = HairlineBorder,
            focusedContainerColor = AbyssSurface,
            unfocusedContainerColor = AbyssSurface,
            focusedLabelColor = CyanPulse,
            unfocusedLabelColor = TextSecondary
        )
    )
}
