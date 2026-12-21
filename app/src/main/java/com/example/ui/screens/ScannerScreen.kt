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
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cancel
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.local.AssetEntity
import com.example.domain.network.DiscoveredHost
import com.example.domain.network.LanDiscoveryResult
import com.example.domain.network.PortFinding
import com.example.domain.risk.RiskPostureReport
import com.example.domain.scanner.MultiStageScanState
import com.example.domain.scanner.ScanProfile
import com.example.domain.scanner.ScanStageConfig
import com.example.domain.scanner.ScanStageStatus
import com.example.domain.scanner.computeScanDiff
import com.example.domain.scheduler.AuditScheduleConfig
import com.example.domain.scheduler.ScheduledAuditRecord
import kotlinx.coroutines.launch
import com.example.ui.components.CyberCard
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TealContainer
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun ScannerScreen(
    assets: List<AssetEntity>,
    scanState: MultiStageScanState,
    riskReport: RiskPostureReport,
    suggestedLocalIp: String,
    lanResult: LanDiscoveryResult?,
    isDiscoveringLan: Boolean,
    lanProgress: Pair<Int, Int>,
    scheduleConfig: AuditScheduleConfig,
    auditHistory: List<ScheduledAuditRecord>,
    onRunScan: (target: String, config: ScanStageConfig) -> Unit,
    onCancelScan: () -> Unit,
    onIngestAllEvidence: (assetId: Long?) -> Unit,
    onSavePortFinding: (host: String, finding: PortFinding) -> Unit,
    onStartLanDiscovery: (prefix: String) -> Unit,
    onCancelLanDiscovery: () -> Unit,
    onSaveHostAsAsset: (DiscoveredHost) -> Unit,
    onScheduleAudit: (target: String, intervalHours: Long, unmeteredOnly: Boolean) -> Unit,
    onCancelAudit: () -> Unit,
    onClearAuditHistory: () -> Unit,
    modifier: Modifier = Modifier
) {
    var targetInput by remember { mutableStateOf(scanState.target) }
    var customPorts by remember { mutableStateOf("") }
    var customUdpPorts by remember { mutableStateOf("") }
    var selectedAsset by remember { mutableStateOf<AssetEntity?>(null) }
    var isAuthorized by remember { mutableStateOf(false) }

    var showAdvanced by remember { mutableStateOf(false) }
    var timeoutMs by remember { mutableIntStateOf(700) }
    var maxConcurrency by remember { mutableIntStateOf(6) }
    var useExternalDoh by remember { mutableStateOf(false) }

    var runPorts by remember { mutableStateOf(true) }
    var runUdp by remember { mutableStateOf(true) }
    var runWeb by remember { mutableStateOf(true) }
    var runTls by remember { mutableStateOf(true) }
    var runDns by remember { mutableStateOf(true) }
    var activeProfile by remember { mutableStateOf<ScanProfile?>(ScanProfile.FULL) }

    val anyStageSelected = runPorts || runUdp || runWeb || runTls || runDns
    val hasResults = scanState.portResult != null ||
        scanState.udpResult != null ||
        scanState.webResult != null ||
        scanState.tlsResult != null ||
        scanState.dnsResult != null

    val listState = rememberLazyListState()
    val uiScope = rememberCoroutineScope()

    Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        LazyColumn(
            state = listState,
            modifier = Modifier.fillMaxSize().widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Column {
                    Text("وحدة الفحص الأمني المتعددة المراحل", style = MaterialTheme.typography.headlineMedium, color = TextPrimary)
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "محركات Kotlin محلية: TCP وUDP (حالة دقيقة)، الويب وOPTIONS و20 مسار HEAD، TLS/SSL، وDNS محلي (مع DoH اختياري).",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            item {
                CyberCard(borderColor = CyanPulse.copy(alpha = 0.35f)) {
                    SectionHeader("إعداد الهدف ومراحل الفحص", Icons.Outlined.Radar, "Security Scan Controller")

                    if (assets.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            assets.forEach { asset ->
                                FilterChip(
                                    selected = selectedAsset?.id == asset.id,
                                    onClick = {
                                        if (selectedAsset?.id == asset.id) selectedAsset = null
                                        else {
                                            selectedAsset = asset
                                            targetInput = asset.targetIdentifier.ifBlank { asset.name }
                                        }
                                    },
                                    label = { Text(asset.name, style = MaterialTheme.typography.labelMedium) },
                                    colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse)
                                )
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    CyberTextField(targetInput, { targetInput = it }, "الهدف المصرّح به (نطاق، URL أو IP)", "example.com أو https://lab.local")
                    Spacer(modifier = Modifier.height(8.dp))
                    CyberTextField(customPorts, { customPorts = it }, "منافذ TCP مخصصة (اختياري — الافتراضي 22 منفذاً)", "22,80,443,8080 أو 8000-8020")

                    Spacer(modifier = Modifier.height(10.dp))
                    Text("ملفات الفحص الجاهزة:", style = MaterialTheme.typography.labelMedium, color = TextSecondary)
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        ScanProfile.entries.forEach { profile ->
                            FilterChip(
                                selected = activeProfile == profile,
                                onClick = {
                                    activeProfile = profile
                                    runPorts = profile.config.runPorts
                                    runUdp = profile.config.runUdp
                                    runWeb = profile.config.runWeb
                                    runTls = profile.config.runTls
                                    runDns = profile.config.runDns
                                    customPorts = profile.config.customPorts
                                },
                                label = { Text(profile.labelAr, style = MaterialTheme.typography.labelMedium) },
                                colors = FilterChipDefaults.filterChipColors(selectedContainerColor = EmeraldContainer, selectedLabelColor = EmeraldSoft)
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(runPorts, { runPorts = !runPorts; activeProfile = null }, { Text("TCP", style = MaterialTheme.typography.labelMedium) }, colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse))
                        FilterChip(runUdp, { runUdp = !runUdp; activeProfile = null }, { Text("UDP", style = MaterialTheme.typography.labelMedium) }, colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse))
                        FilterChip(runWeb, { runWeb = !runWeb; activeProfile = null }, { Text("الويب", style = MaterialTheme.typography.labelMedium) }, colors = FilterChipDefaults.filterChipColors(selectedContainerColor = TealContainer, selectedLabelColor = TealSecondary))
                        FilterChip(runTls, { runTls = !runTls; activeProfile = null }, { Text("TLS/SSL", style = MaterialTheme.typography.labelMedium) }, colors = FilterChipDefaults.filterChipColors(selectedContainerColor = EmeraldContainer, selectedLabelColor = EmeraldSoft))
                        FilterChip(runDns, { runDns = !runDns; activeProfile = null }, { Text("DNS", style = MaterialTheme.typography.labelMedium) }, colors = FilterChipDefaults.filterChipColors(selectedContainerColor = AmberContainer, selectedLabelColor = AmberSoft))
                    }

                    TextButton(
                        onClick = { showAdvanced = !showAdvanced },
                        modifier = Modifier.testTag("toggle_advanced_settings")
                    ) {
                        Icon(Icons.Outlined.Tune, contentDescription = null, modifier = Modifier.size(16.dp), tint = CyanPulse)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (showAdvanced) "إخفاء الإعدادات المتقدمة" else "إعدادات متقدمة (المهلة، التزامن، UDP، DoH)", style = MaterialTheme.typography.labelMedium, color = CyanPulse)
                    }

                    AnimatedVisibility(visible = showAdvanced) {
                        Surface(shape = RoundedCornerShape(10.dp), color = AbyssSurface, modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                CyberTextField(customUdpPorts, { customUdpPorts = it }, "منافذ UDP مخصصة (الافتراضي 53,123,3478)", "53,123,514,3478")
                                Text("مهلة الاتصال (ms):", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(450, 700, 1200, 2000).forEach { ms ->
                                        FilterChip(timeoutMs == ms, { timeoutMs = ms }, { Text("$ms", style = MaterialTheme.typography.labelSmall) })
                                    }
                                }
                                Text("التزامن (Threads):", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(2, 4, 6, 10).forEach { conc ->
                                        FilterChip(maxConcurrency == conc, { maxConcurrency = conc }, { Text("$conc", style = MaterialTheme.typography.labelSmall) })
                                    }
                                }
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text("استخدام DoH خارجي (Google DNS)", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                                        Text("مطلوب فقط لجلب SPF/DMARC/CAA/DNSSEC", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                                    }
                                    Switch(checked = useExternalDoh, onCheckedChange = { useExternalDoh = it })
                                }
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (isAuthorized) EmeraldContainer.copy(alpha = 0.35f) else AmberContainer.copy(alpha = 0.35f),
                        border = BorderStroke(1.dp, if (isAuthorized) EmeraldSoft.copy(alpha = 0.4f) else AmberSoft.copy(alpha = 0.4f)),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)) {
                            Checkbox(checked = isAuthorized, onCheckedChange = { isAuthorized = it }, colors = CheckboxDefaults.colors(checkedColor = CyanPulse, uncheckedColor = AmberSoft))
                            Text("أؤكد أنني أملك تصريحاً صريحاً لفحص هذا الهدف (مختبر أو أصل مملوك).", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
                    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                onRunScan(
                                    targetInput,
                                    ScanStageConfig(
                                        runPorts = runPorts,
                                        runUdp = runUdp,
                                        runWeb = runWeb,
                                        runTls = runTls,
                                        runDns = runDns,
                                        customPorts = customPorts,
                                        customUdpPorts = customUdpPorts,
                                        timeoutMs = timeoutMs,
                                        maxConcurrency = maxConcurrency,
                                        useExternalDoh = useExternalDoh
                                    )
                                )
                            },
                            enabled = isAuthorized && anyStageSelected && targetInput.isNotBlank() && !scanState.isRunning,
                            modifier = Modifier.weight(1f).height(48.dp).testTag("start_multistage_scan_button"),
                            colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            if (scanState.isRunning) {
                                CircularProgressIndicator(modifier = Modifier.size(18.dp), color = OnCyanDark, strokeWidth = 2.dp)
                                Spacer(modifier = Modifier.width(8.dp))
                                Text("جارٍ الفحص...", style = MaterialTheme.typography.labelLarge)
                            } else {
                                Icon(Icons.Outlined.PlayArrow, contentDescription = null)
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("تشغيل الفحص", style = MaterialTheme.typography.labelLarge)
                            }
                        }

                        if (scanState.isRunning) {
                            OutlinedButton(
                                onClick = onCancelScan,
                                modifier = Modifier.height(48.dp).testTag("stop_multistage_scan_button"),
                                border = BorderStroke(1.dp, CrimsonSoft),
                                shape = RoundedCornerShape(12.dp)
                            ) {
                                Icon(Icons.Outlined.Stop, contentDescription = null, tint = CrimsonSoft)
                                Spacer(modifier = Modifier.width(4.dp))
                                Text("إيقاف", color = CrimsonSoft, style = MaterialTheme.typography.labelLarge)
                            }
                        }
                    }

                    if (!scanState.errorMessage.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(scanState.errorMessage, style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                    }
                }
            }

            if (scanState.target.isNotBlank() && (scanState.isRunning || hasResults || scanState.stageLogs.isNotEmpty())) {
                item {
                    CyberCard {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            Text("مسار التنفيذ (${scanState.target})", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                            if (hasResults && !scanState.isRunning) {
                                TextButton(onClick = { onIngestAllEvidence(selectedAsset?.id) }, modifier = Modifier.testTag("ingest_all_evidence_button")) {
                                    Icon(Icons.Outlined.SaveAlt, contentDescription = null, modifier = Modifier.size(16.dp), tint = CyanPulse)
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("حفظ كأدلة", style = MaterialTheme.typography.labelMedium, color = CyanPulse)
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        StageStatusRow("1. منافذ TCP وكشف الخدمات", Icons.Outlined.Lan, scanState.portsStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("2. فحص UDP وتصنيف الحالة", Icons.Outlined.Hub, scanState.udpStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("3. الويب وOPTIONS و20 مسار HEAD", Icons.Outlined.Public, scanState.webStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("4. تحليل شهادة وإعدادات TLS/SSL", Icons.Outlined.Lock, scanState.tlsStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("5. تحليل DNS", Icons.Outlined.Dns, scanState.dnsStage)
                    }
                }
            }

            scanState.previousSnapshot?.takeIf { !scanState.isRunning && scanState.completedAt != null }?.let { prev ->
                item {
                    val diff = computeScanDiff(prev, scanState)
                    CyberCard(borderColor = TealSecondary.copy(alpha = 0.4f)) {
                        SectionHeader("مقارنة عميقة مع الفحص السابق", Icons.Outlined.Radar, diff.target)
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            StatusPill("TCP ${signedDelta(diff.tcpDelta)}", CyanPulse, CyanContainer, showDot = false, modifier = Modifier.weight(1f))
                            StatusPill("UDP ${signedDelta(diff.udpDelta)}", TealSecondary, TealContainer, showDot = false, modifier = Modifier.weight(1f))
                            StatusPill("رؤوس ناقصة ${signedDelta(diff.missingHeadersDelta)}", if (diff.missingHeadersDelta > 0) AmberSoft else EmeraldSoft, if (diff.missingHeadersDelta > 0) AmberContainer else EmeraldContainer, showDot = false, modifier = Modifier.weight(1f))
                        }
                        if (diff.addedTcpPorts.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text("منافذ TCP جديدة: ${diff.addedTcpPorts.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                        }
                        if (diff.removedTcpPorts.isNotEmpty()) {
                            Text("منافذ TCP أُغلقت: ${diff.removedTcpPorts.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = EmeraldSoft)
                        }
                        if (diff.newlyFixedHeaders.isNotEmpty()) {
                            Text("رؤوس أمان أُضيفت: ${diff.newlyFixedHeaders.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = EmeraldSoft)
                        }
                        if (diff.newlyMissingHeaders.isNotEmpty()) {
                            Text("رؤوس أمان اختفت: ${diff.newlyMissingHeaders.joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                        }
                    }
                }
            }

            if (hasResults && !scanState.isRunning) {
                item {
                    ScanExecutiveSummaryCard(scanState = scanState, riskReport = riskReport)
                }
            }

            item {
                NetworkMapperCard(scanState = scanState, lanResult = lanResult)
            }
            if (scanState.stageLogs.isNotEmpty()) {
                item { StageLogCard(scanState.stageLogs) }
            }
            scanState.udpResult?.let { item { UdpScanResultCard(it) } }
            scanState.portResult?.let {
                item {
                    PortScanResultCard(
                        ports = it,
                        onSavePortFinding = onSavePortFinding,
                        behindCdnProvider = scanState.webResult?.behindCdnProvider.orEmpty()
                    )
                }
            }
            if (!scanState.isRunning && (scanState.portResult != null || scanState.webResult != null)) {
                val osHint = com.example.domain.network.PassiveOsHintEngine.infer(
                    portScan = scanState.portResult,
                    webResult = scanState.webResult
                )
                if (osHint != null) {
                    item { PassiveOsHintCard(osHint) }
                }
            }
            scanState.webResult?.let { item { WebResultCard(it) } }
            scanState.tlsResult?.let { item { TlsResultCard(it) } }
            scanState.dnsResult?.let { item { DnsResultCard(it) } }

            item {
                LanDiscoveryCard(
                    suggestedLocalIp = suggestedLocalIp,
                    isAuthorized = isAuthorized,
                    isDiscovering = isDiscoveringLan,
                    progress = lanProgress,
                    result = lanResult,
                    onStartDiscovery = onStartLanDiscovery,
                    onCancelDiscovery = onCancelLanDiscovery,
                    onSelectTarget = { ip ->
                        targetInput = ip
                        if (isAuthorized && !scanState.isRunning) {
                            onRunScan(
                                ip,
                                ScanStageConfig(
                                    runPorts = runPorts,
                                    runUdp = runUdp,
                                    runWeb = runWeb,
                                    runTls = runTls,
                                    runDns = runDns,
                                    customPorts = customPorts,
                                    customUdpPorts = customUdpPorts,
                                    timeoutMs = timeoutMs,
                                    maxConcurrency = maxConcurrency,
                                    useExternalDoh = useExternalDoh
                                )
                            )
                            uiScope.launch { listState.animateScrollToItem(0) }
                        }
                    },
                    onSaveHostAsAsset = onSaveHostAsAsset
                )
            }
            item {
                ScheduledAuditCard(
                    currentTarget = targetInput,
                    isAuthorized = isAuthorized,
                    config = scheduleConfig,
                    history = auditHistory,
                    onSchedule = onScheduleAudit,
                    onCancel = onCancelAudit,
                    onClearHistory = onClearAuditHistory
                )
            }
        }
    }
}

@Composable
private fun StageStatusRow(label: String, icon: ImageVector, status: ScanStageStatus) {
    val (statusText, color) = when (status) {
        ScanStageStatus.RUNNING -> "جارٍ التنفيذ..." to CyanPulse
        ScanStageStatus.DONE -> "مكتمل" to EmeraldSoft
        ScanStageStatus.SKIPPED -> "متخطّى" to SlateNoMatch
        ScanStageStatus.CANCELLED -> "مُوقَف" to CrimsonSoft
        ScanStageStatus.IDLE -> "بانتظار" to TextSecondary
    }
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(8.dp)).background(AbyssSurface).padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            when (status) {
                ScanStageStatus.RUNNING -> CircularProgressIndicator(modifier = Modifier.size(16.dp), color = CyanPulse, strokeWidth = 2.dp)
                ScanStageStatus.DONE -> Icon(Icons.Outlined.CheckCircle, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
                ScanStageStatus.CANCELLED -> Icon(Icons.Outlined.Cancel, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
                else -> Icon(icon, contentDescription = null, tint = color, modifier = Modifier.size(16.dp))
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(label, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
        }
        Text(statusText, style = MaterialTheme.typography.labelSmall, color = color, fontWeight = FontWeight.Bold)
    }
}

private fun signedDelta(value: Int): String = if (value > 0) "+$value" else value.toString()
