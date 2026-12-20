package com.example.ui.screens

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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.PlayArrow
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.SaveAlt
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.data.local.AssetEntity
import com.example.domain.network.PortFinding
import com.example.domain.scanner.MultiStageScanState
import com.example.domain.scanner.ScanProfile
import com.example.domain.scanner.ScanStageConfig
import com.example.domain.scanner.ScanStageStatus
import com.example.ui.components.CyberCard
import com.example.ui.components.LtrTechText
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
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TealContainer
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun ScannerScreen(
    assets: List<AssetEntity>,
    scanState: MultiStageScanState,
    onRunScan: (target: String, config: ScanStageConfig) -> Unit,
    onIngestAllEvidence: (assetId: Long?) -> Unit,
    onSavePortFinding: (host: String, finding: PortFinding) -> Unit,
    modifier: Modifier = Modifier
) {
    var targetInput by remember { mutableStateOf(scanState.target) }
    var customPorts by remember { mutableStateOf("") }
    var selectedAsset by remember { mutableStateOf<AssetEntity?>(null) }
    var isAuthorized by remember { mutableStateOf(false) }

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

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            item {
                Column {
                    Text(
                        text = "وحدة الفحص الأمني المتعددة المراحل",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "محركات Kotlin محلية مستقلة: منافذ TCP وUDP (53/123/3478)، فحوص الويب وOPTIONS و20 مسار HEAD، تحليل TLS/SSL، وتحليل DNS. يستمر الفحص عند التنقل بين التبويبات.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            // Target & Stage Controller Card
            item {
                CyberCard(borderColor = CyanPulse.copy(alpha = 0.35f)) {
                    SectionHeader(
                        title = "إعداد الهدف ومراحل الفحص",
                        icon = Icons.Outlined.Radar,
                        subtitle = "Security Scan Controller"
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
                                            targetInput = asset.targetIdentifier.ifBlank { asset.name }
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
                        value = targetInput,
                        onValueChange = { targetInput = it },
                        label = "الهدف المصرّح به (نطاق، URL أو IP)",
                        placeholder = "example.com أو https://lab.local"
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    CyberTextField(
                        value = customPorts,
                        onValueChange = { customPorts = it },
                        label = "منافذ TCP مخصصة (اختياري — الافتراضي 22 منفذاً)",
                        placeholder = "22,80,443,8080 أو 8000-8020"
                    )

                    Spacer(modifier = Modifier.height(10.dp))
                    Text("ملفات الفحص الجاهزة (Scan Profiles):", style = MaterialTheme.typography.labelMedium, color = TextSecondary)
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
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
                                    if (profile.config.customPorts.isNotBlank()) {
                                        customPorts = profile.config.customPorts
                                    } else if (profile == ScanProfile.FULL || profile == ScanProfile.NETWORK_PORTS) {
                                        customPorts = ""
                                    }
                                },
                                label = { Text(profile.labelAr, style = MaterialTheme.typography.labelMedium) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = EmeraldContainer,
                                    selectedLabelColor = EmeraldSoft
                                )
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilterChip(
                            selected = runPorts,
                            onClick = { runPorts = !runPorts; activeProfile = null },
                            label = { Text("TCP", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyanContainer,
                                selectedLabelColor = CyanPulse
                            )
                        )
                        FilterChip(
                            selected = runUdp,
                            onClick = { runUdp = !runUdp; activeProfile = null },
                            label = { Text("UDP (53/123/3478)", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyanContainer,
                                selectedLabelColor = CyanPulse
                            )
                        )
                        FilterChip(
                            selected = runWeb,
                            onClick = { runWeb = !runWeb; activeProfile = null },
                            label = { Text("بصمة الويب", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = TealContainer,
                                selectedLabelColor = TealSecondary
                            )
                        )
                        FilterChip(
                            selected = runTls,
                            onClick = { runTls = !runTls; activeProfile = null },
                            label = { Text("TLS/SSL", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = EmeraldContainer,
                                selectedLabelColor = EmeraldSoft
                            )
                        )
                        FilterChip(
                            selected = runDns,
                            onClick = { runDns = !runDns; activeProfile = null },
                            label = { Text("DNS/SPF", style = MaterialTheme.typography.labelMedium) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = AmberContainer,
                                selectedLabelColor = AmberSoft
                            )
                        )
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (isAuthorized) EmeraldContainer.copy(alpha = 0.35f) else AmberContainer.copy(alpha = 0.35f),
                        border = BorderStroke(
                            1.dp,
                            if (isAuthorized) EmeraldSoft.copy(alpha = 0.4f) else AmberSoft.copy(alpha = 0.4f)
                        ),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                        ) {
                            Checkbox(
                                checked = isAuthorized,
                                onCheckedChange = { isAuthorized = it },
                                colors = CheckboxDefaults.colors(checkedColor = CyanPulse, uncheckedColor = AmberSoft)
                            )
                            Text(
                                text = "أؤكد أنني أملك تصريحاً صريحاً لفحص هذا الهدف (مختبر أو أصل مملوك).",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextPrimary
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(12.dp))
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
                                    customPorts = customPorts
                                )
                            )
                        },
                        enabled = isAuthorized && anyStageSelected && targetInput.isNotBlank() && !scanState.isRunning,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("start_multistage_scan_button"),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = CyanPulse,
                            contentColor = OnCyanDark
                        ),
                        shape = RoundedCornerShape(12.dp)
                    ) {
                        if (scanState.isRunning) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(18.dp),
                                color = OnCyanDark,
                                strokeWidth = 2.dp
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(scanState.currentStageLabel.ifBlank { "جارٍ الفحص..." }, style = MaterialTheme.typography.labelLarge)
                        } else {
                            Icon(Icons.Outlined.PlayArrow, contentDescription = null)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("تشغيل الفحص الشامل", style = MaterialTheme.typography.labelLarge)
                        }
                    }

                    if (!scanState.errorMessage.isNullOrBlank()) {
                        Spacer(modifier = Modifier.height(8.dp))
                        Text(scanState.errorMessage, style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                    }
                }
            }

            // Pipeline Status Matrix
            if (scanState.target.isNotBlank() && (scanState.isRunning || hasResults)) {
                item {
                    CyberCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "مسار التنفيذ (${scanState.target})",
                                style = MaterialTheme.typography.titleMedium,
                                color = TextPrimary
                            )
                            if (hasResults && !scanState.isRunning) {
                                TextButton(
                                    onClick = { onIngestAllEvidence(selectedAsset?.id) },
                                    modifier = Modifier.testTag("ingest_all_evidence_button")
                                ) {
                                    Icon(Icons.Outlined.SaveAlt, contentDescription = null, modifier = Modifier.size(16.dp), tint = CyanPulse)
                                    Spacer(modifier = Modifier.width(4.dp))
                                    Text("حفظ كأدلة", style = MaterialTheme.typography.labelMedium, color = CyanPulse)
                                }
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        StageStatusRow("1. منافذ TCP وكشف الخدمات", Icons.Outlined.Lan, scanState.portsStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("2. فحص UDP (DNS/53 · NTP/123 · STUN/3478)", Icons.Outlined.Hub, scanState.udpStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("3. الويب وOPTIONS و20 مسار HEAD", Icons.Outlined.Public, scanState.webStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("4. تحليل شهادة وإعدادات TLS/SSL", Icons.Outlined.Lock, scanState.tlsStage)
                        Spacer(modifier = Modifier.height(6.dp))
                        StageStatusRow("5. تحليل DNS وSPF وDMARC وDNSSEC", Icons.Outlined.Dns, scanState.dnsStage)
                    }
                }
            }

            // Live Scan Comparison (when target re-scanned in session)
            scanState.previousSnapshot?.takeIf { !scanState.isRunning && scanState.completedAt != null }?.let { prev ->
                item {
                    val tcpNow = scanState.portResult?.openFindings?.size ?: 0
                    val udpNow = scanState.udpResult?.findings?.count { it.reachable } ?: 0
                    val hdrNow = scanState.webResult?.securityHeaders?.count { !it.present } ?: 0
                    val tcpDiff = tcpNow - prev.openTcpCount
                    val udpDiff = udpNow - prev.openUdpCount
                    val hdrDiff = hdrNow - prev.missingHeadersCount
                    CyberCard(borderColor = TealSecondary.copy(alpha = 0.4f)) {
                        SectionHeader(
                            title = "مقارنة الفحص الحالي بالسابق",
                            icon = Icons.Outlined.Radar,
                            subtitle = prev.target
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            StatusPill("TCP ${signedDelta(tcpDiff)}", CyanPulse, CyanContainer, showDot = false, modifier = Modifier.weight(1f))
                            StatusPill("UDP ${signedDelta(udpDiff)}", TealSecondary, TealContainer, showDot = false, modifier = Modifier.weight(1f))
                            StatusPill("رؤوس ناقصة ${signedDelta(hdrDiff)}", if (hdrDiff > 0) AmberSoft else EmeraldSoft, if (hdrDiff > 0) AmberContainer else EmeraldContainer, showDot = false, modifier = Modifier.weight(1f))
                        }
                    }
                }
            }

            // Stage 2: UDP Multi-Port Results
            scanState.udpResult?.let { udp ->
                item {
                    CyberCard(borderColor = if (udp.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
                        SectionHeader(
                            title = "نتائج فحص UDP المتعدد المنافذ",
                            icon = Icons.Outlined.Hub,
                            subtitle = if (udp.error != null) udp.error else "${udp.findings.count { it.reachable }}/${udp.findings.size} يستجيب · ${udp.resolvedIp} · ${udp.durationMs}ms"
                        )
                        if (udp.error == null) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                udp.findings.forEach { uf ->
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = AbyssSurface,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Column(modifier = Modifier.padding(10.dp)) {
                                            Row(
                                                modifier = Modifier.fillMaxWidth(),
                                                horizontalArrangement = Arrangement.SpaceBetween,
                                                verticalAlignment = Alignment.CenterVertically
                                            ) {
                                                LtrTechText("UDP/${uf.port} · ${uf.protocolName}", color = if (uf.reachable) EmeraldSoft else TextSecondary)
                                                StatusPill(
                                                    label = if (uf.reachable) "يستجيب (${uf.latencyMs}ms)" else "لا استجابة",
                                                    color = if (uf.reachable) EmeraldSoft else SlateNoMatch,
                                                    containerColor = if (uf.reachable) EmeraldContainer else SlateContainer,
                                                    showDot = false
                                                )
                                            }
                                            if (uf.reachable && uf.responseSummary.isNotBlank()) {
                                                LtrTechText(uf.responseSummary, color = CyanPulse)
                                            } else if (!uf.error.isNullOrBlank()) {
                                                Text(uf.error, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Stage 1: TCP Port Scan Results
            scanState.portResult?.let { ports ->
                item {
                    CyberCard(borderColor = if (ports.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
                        SectionHeader(
                            title = "نتائج فحص المنافذ والخدمات",
                            icon = Icons.Outlined.Lan,
                            subtitle = if (ports.error != null) ports.error else "${ports.openFindings.size} مفتوح من ${ports.scannedCount} · ${ports.resolvedIp} · ${ports.durationMs}ms"
                        )
                        if (ports.error == null) {
                            Spacer(modifier = Modifier.height(10.dp))
                            if (ports.openFindings.isEmpty()) {
                                Text("لم تُرصد منافذ TCP مفتوحة ضمن النطاق المفحوص.", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                            } else {
                                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    ports.openFindings.forEach { pf ->
                                        Surface(
                                            shape = RoundedCornerShape(10.dp),
                                            color = AbyssSurface,
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Row(
                                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                                                verticalAlignment = Alignment.CenterVertically,
                                                horizontalArrangement = Arrangement.SpaceBetween
                                            ) {
                                                Column(modifier = Modifier.weight(1f)) {
                                                    LtrTechText(text = "TCP/${pf.port} · ${pf.serviceName} (${pf.latencyMs}ms)", color = CyanPulse)
                                                    if (pf.banner.isNotBlank()) {
                                                        Text(pf.banner, style = MaterialTheme.typography.bodySmall, color = TextSecondary, maxLines = 2)
                                                    }
                                                    if (pf.extractedProduct.isNotBlank()) {
                                                        Text(
                                                            text = "هوية: ${pf.extractedVendor.ifBlank { "?" }}:${pf.extractedProduct}:${pf.extractedVersion.ifBlank { "?" }} (ثقة ${pf.detectionConfidence}%)",
                                                            style = MaterialTheme.typography.labelSmall,
                                                            color = EmeraldSoft
                                                        )
                                                    }
                                                }
                                                TextButton(onClick = { onSavePortFinding(ports.host, pf) }) {
                                                    Text("دليل", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Stage 2: Web Fingerprinting & Metadata
            scanState.webResult?.let { web ->
                item {
                    CyberCard(borderColor = if (web.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
                        SectionHeader(
                            title = "بصمة الويب ورؤوس الأمان",
                            icon = Icons.Outlined.Public,
                            subtitle = if (web.error != null) web.error else "HTTP ${web.statusCode} · ${web.latencyMs}ms"
                        )
                        if (web.error == null) {
                            Spacer(modifier = Modifier.height(8.dp))
                            if (web.serverHeader.isNotBlank()) LtrTechText("Server: ${web.serverHeader}", color = CyanPulse)
                            if (web.poweredByHeader.isNotBlank()) LtrTechText("X-Powered-By: ${web.poweredByHeader}", color = TealSecondary)
                            if (web.corsWildcard) {
                                Spacer(modifier = Modifier.height(4.dp))
                                StatusPill("CORS مفتوح (*)", AmberSoft, AmberContainer, showDot = false)
                            }
                            if (web.detectedTech.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(8.dp))
                                Text("التقنيات المرصودة:", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                                web.detectedTech.forEach { t ->
                                    Text("• ${t.name} (${t.confidence}%) — ${t.evidence}", style = MaterialTheme.typography.bodySmall, color = TealSecondary)
                                }
                            }
                            Spacer(modifier = Modifier.height(8.dp))
                            Text("رؤوس الأمان:", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                            web.securityHeaders.forEach { h ->
                                val note = when {
                                    !h.present -> "✗ ${h.name}"
                                    h.weakReason.isNotBlank() -> "⚠ ${h.name} — ${h.weakReason}"
                                    else -> "✓ ${h.name}"
                                }
                                val hdrColor = when {
                                    !h.present -> AmberSoft
                                    h.weakReason.isNotBlank() -> AmberSoft
                                    else -> EmeraldSoft
                                }
                                Text(
                                    text = note,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = hdrColor
                                )
                            }
                            web.methodsAudit?.let { audit ->
                                if (audit.statusCode > 0 || audit.allowedMethods.isNotEmpty() || audit.corsAllowedMethods.isNotEmpty()) {
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Text("تدقيق طرق HTTP (OPTIONS):", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                                    LtrTechText(
                                        text = "HTTP ${audit.statusCode} · Allow: ${audit.allowedMethods.joinToString(", ").ifBlank { "—" }}",
                                        color = if (audit.dangerousMethods.isNotEmpty()) AmberSoft else TextSecondary
                                    )
                                    if (audit.corsAllowedMethods.isNotEmpty()) {
                                        LtrTechText(
                                            text = "CORS Methods: ${audit.corsAllowedMethods.joinToString(", ")}",
                                            color = if (audit.dangerousMethods.isNotEmpty()) AmberSoft else TextSecondary
                                        )
                                    }
                                }
                            }
                            if (web.cookieWarnings.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(6.dp))
                                Text("تنبيهات ملفات الارتباط:", style = MaterialTheme.typography.labelMedium, color = AmberSoft)
                                web.cookieWarnings.forEach { w ->
                                    Text("• $w", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                                }
                            }
                            if (web.wellKnownChecks.isNotEmpty()) {
                                val accessibleCount = web.wellKnownChecks.count { it.accessible }
                                Spacer(modifier = Modifier.height(8.dp))
                                Text(
                                    text = "استكشاف المسارات القياسية (HTTP HEAD — ${accessibleCount}/${web.wellKnownChecks.size} متاح):",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = TextPrimary
                                )
                                web.wellKnownChecks.forEach { wk ->
                                    Text(
                                        text = "${if (wk.accessible) "✓" else "—"} ${wk.path} (HTTP ${wk.statusCode}) — ${wk.note}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = if (wk.accessible) CyanPulse else TextSecondary
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // Stage 3: TLS/SSL Analyzer
            scanState.tlsResult?.let { tls ->
                item {
                    CyberCard(
                        borderColor = when {
                            tls.error != null || tls.isExpired -> CrimsonSoft.copy(alpha = 0.45f)
                            tls.warnings.isNotEmpty() -> AmberSoft.copy(alpha = 0.45f)
                            else -> EmeraldSoft.copy(alpha = 0.35f)
                        }
                    ) {
                        SectionHeader(
                            title = "تحليل TLS/SSL والشهادة",
                            icon = Icons.Outlined.Lock,
                            subtitle = if (tls.error != null) tls.error else "${tls.protocol} · متبقي ${tls.daysRemaining} يوماً"
                        )
                        if (tls.error == null) {
                            Spacer(modifier = Modifier.height(8.dp))
                            LtrTechText("Cipher: ${tls.cipherSuite}", color = CyanPulse)
                            LtrTechText("Validity: ${tls.validFrom} → ${tls.validUntil}", color = TextPrimary)
                            Row(
                                modifier = Modifier.padding(top = 6.dp),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                StatusPill(
                                    label = when (tls.hostnameMatches) {
                                        true -> "SAN/CN مطابق"
                                        false -> "عدم تطابق الاسم"
                                        null -> "SAN غير معروف"
                                    },
                                    color = if (tls.hostnameMatches == false) CrimsonSoft else EmeraldSoft,
                                    containerColor = if (tls.hostnameMatches == false) CrimsonContainer else EmeraldContainer,
                                    showDot = false
                                )
                                if (tls.isSelfSigned) {
                                    StatusPill("موقّعة ذاتياً", AmberSoft, AmberContainer, showDot = false)
                                }
                            }
                            if (tls.subjectAltNames.isNotEmpty()) {
                                Spacer(modifier = Modifier.height(4.dp))
                                Text("SANs: ${tls.subjectAltNames.take(5).joinToString(", ")}", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                            }
                            tls.warnings.forEach { w ->
                                Spacer(modifier = Modifier.height(4.dp))
                                Text("⚠ $w", style = MaterialTheme.typography.bodySmall, color = if (tls.isExpired) CrimsonSoft else AmberSoft)
                            }
                        }
                    }
                }
            }

            // Stage 4: DNS Analyzer
            scanState.dnsResult?.let { dns ->
                item {
                    CyberCard(borderColor = if (dns.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
                        SectionHeader(
                            title = "تحليل DNS وSPF وDMARC وDNSSEC",
                            icon = Icons.Outlined.Dns,
                            subtitle = if (dns.error != null) dns.error else "${dns.aRecords.size} A · ${dns.mxRecords.size} MX · ${dns.latencyMs}ms"
                        )
                        if (dns.error == null) {
                            Spacer(modifier = Modifier.height(8.dp))
                            if (dns.aRecords.isNotEmpty()) LtrTechText("A: ${dns.aRecords.joinToString(", ")}", color = EmeraldSoft)
                            if (dns.nsRecords.isNotEmpty()) LtrTechText("NS: ${dns.nsRecords.take(3).joinToString(", ")}", color = TextSecondary)
                            if (dns.mxRecords.isNotEmpty()) LtrTechText("MX: ${dns.mxRecords.take(3).joinToString(", ")}", color = TextSecondary)
                            Spacer(modifier = Modifier.height(6.dp))
                            Row(
                                modifier = Modifier.horizontalScroll(rememberScrollState()),
                                horizontalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                StatusPill(
                                    label = if (dns.spfRecord.isNotBlank()) "SPF ✓" else "SPF مفقود",
                                    color = if (dns.spfRecord.isNotBlank()) EmeraldSoft else AmberSoft,
                                    containerColor = if (dns.spfRecord.isNotBlank()) EmeraldContainer else AmberContainer,
                                    showDot = false
                                )
                                StatusPill(
                                    label = if (dns.dmarcRecord.isNotBlank()) "DMARC ✓" else "DMARC مفقود",
                                    color = if (dns.dmarcRecord.isNotBlank()) EmeraldSoft else AmberSoft,
                                    containerColor = if (dns.dmarcRecord.isNotBlank()) EmeraldContainer else AmberContainer,
                                    showDot = false
                                )
                                StatusPill(
                                    label = when (dns.dnssecValidated) {
                                        true -> "DNSSEC ✓"
                                        false -> "DNSSEC غير مُفعّل"
                                        null -> "DNSSEC غير متاح"
                                    },
                                    color = if (dns.dnssecValidated == true) EmeraldSoft else SlateNoMatch,
                                    containerColor = if (dns.dnssecValidated == true) EmeraldContainer else SlateContainer,
                                    showDot = false
                                )
                            }
                            dns.udpProbe?.let { udp ->
                                Spacer(modifier = Modifier.height(8.dp))
                                Surface(
                                    shape = RoundedCornerShape(8.dp),
                                    color = AbyssSurface,
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Column(modifier = Modifier.padding(10.dp)) {
                                        Text(
                                            text = "فحص UDP/DNS (المنفذ 53):",
                                            style = MaterialTheme.typography.labelMedium,
                                            color = if (udp.reachable) EmeraldSoft else TextSecondary
                                        )
                                        if (udp.reachable) {
                                            LtrTechText(
                                                text = "RCODE: ${udp.rcodeLabel} (${udp.rcode}) · Answers: ${udp.answerCount} · ${udp.latencyMs}ms${if (udp.truncated) " · TC" else ""}",
                                                color = CyanPulse
                                            )
                                        } else {
                                            Text(
                                                text = udp.error ?: "لا توجد استجابة على UDP/53",
                                                style = MaterialTheme.typography.bodySmall,
                                                color = TextSecondary
                                            )
                                        }
                                    }
                                }
                            }
                            dns.warnings.forEach { w ->
                                Spacer(modifier = Modifier.height(4.dp))
                                Text("⚠ $w", style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                            }
                        }
                    }
                }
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
        ScanStageStatus.IDLE -> "بانتظار" to TextSecondary
    }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(AbyssSurface)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            if (status == ScanStageStatus.RUNNING) {
                CircularProgressIndicator(modifier = Modifier.size(16.dp), color = CyanPulse, strokeWidth = 2.dp)
            } else {
                Icon(
                    imageVector = if (status == ScanStageStatus.DONE) Icons.Outlined.CheckCircle else icon,
                    contentDescription = null,
                    tint = color,
                    modifier = Modifier.size(16.dp)
                )
            }
            Spacer(modifier = Modifier.width(8.dp))
            Text(label, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
        }
        Text(statusText, style = MaterialTheme.typography.labelSmall, color = color, fontWeight = FontWeight.Bold)
    }
}

private fun signedDelta(value: Int): String = if (value > 0) "+$value" else value.toString()
