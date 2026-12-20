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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.example.data.local.EvidenceEntity
import com.example.domain.evidence.UnifiedAnalysisSummary
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import com.example.domain.network.DnsLookupResult
import com.example.domain.network.NetworkSnapshot
import com.example.domain.network.PortFinding
import com.example.domain.network.PortScanResult
import com.example.domain.network.WebFingerprintResult
import com.example.ui.components.CyberCard
import com.example.ui.components.EmptyStatePanel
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
import com.example.ui.theme.DeckSurface
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.TealContainer
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun AssetsAndEvidenceScreen(
    assets: List<AssetEntity>,
    evidenceItems: List<EvidenceEntity>,
    unifiedSummary: UnifiedAnalysisSummary,
    networkSnapshot: NetworkSnapshot,
    dnsResult: DnsLookupResult?,
    isDnsLoading: Boolean,
    portScanResult: PortScanResult?,
    isPortScanning: Boolean,
    webFingerprintResult: WebFingerprintResult?,
    isWebFingerprinting: Boolean,
    onAddAsset: (String, String, String, String, String, String, String, String) -> Unit,
    onDeleteAsset: (Long) -> Unit,
    onAddEvidence: (AssetEntity?, String, String, String, String) -> Unit,
    onDeleteEvidence: (Long) -> Unit,
    onRefreshNetwork: () -> Unit,
    onLookupDns: (String) -> Unit,
    onRunPortScan: (String, String) -> Unit,
    onSavePortEvidence: (String, PortFinding) -> Unit,
    onRunWebFingerprint: (String) -> Unit,
    onSaveWebEvidence: (WebFingerprintResult) -> Unit,
    modifier: Modifier = Modifier
) {
    var subTab by remember { mutableIntStateOf(0) } // 0 = Assets, 1 = Evidence Graph, 2 = Network Diagnostics
    var showAddAssetDialog by remember { mutableStateOf(false) }
    var showAddEvidenceDialog by remember { mutableStateOf(false) }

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
                        text = "الأصول والأدلة والشبكة",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "إدارة الأصول المصرّح بها، ربط الأدلة الموحّد، وتشخيص الشبكة الآمن.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            item {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    listOf("الأصول (${assets.size})", "الأدلة (${evidenceItems.size})", "الشبكة").forEachIndexed { idx, label ->
                        SegmentedButton(
                            selected = subTab == idx,
                            onClick = { subTab = idx },
                            shape = SegmentedButtonDefaults.itemShape(idx, 3),
                            colors = SegmentedButtonDefaults.colors(
                                activeContainerColor = CyanContainer,
                                activeContentColor = CyanPulse,
                                inactiveContainerColor = CardSurface,
                                inactiveContentColor = TextSecondary
                            )
                        ) {
                            Text(label, style = MaterialTheme.typography.labelMedium, maxLines = 1)
                        }
                    }
                }
            }

            when (subTab) {
                0 -> {
                    if (assets.isEmpty()) {
                        item {
                            EmptyStatePanel(
                                icon = Icons.Outlined.Dns,
                                title = stringResource(R.string.empty_assets_title),
                                body = stringResource(R.string.empty_assets_body),
                                action = {
                                    Button(
                                        onClick = { showAddAssetDialog = true },
                                        colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
                                    ) {
                                        Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("إضافة أصل جديد", style = MaterialTheme.typography.labelLarge)
                                    }
                                }
                            )
                        }
                    } else {
                        items(assets, key = { it.id }) { asset ->
                            CyberCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(asset.name, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                                            Spacer(modifier = Modifier.width(8.dp))
                                            StatusPill(asset.assetType, CyanPulse, CyanContainer, showDot = false)
                                        }
                                        Spacer(modifier = Modifier.height(4.dp))
                                        LtrTechText(text = asset.targetIdentifier, color = TextSecondary)
                                    }
                                    IconButton(onClick = { onDeleteAsset(asset.id) }) {
                                        Icon(
                                            Icons.Outlined.DeleteOutline,
                                            contentDescription = stringResource(R.string.cd_delete),
                                            tint = TextSecondary
                                        )
                                    }
                                }
                                if (asset.vendor.isNotBlank() || asset.product.isNotBlank() || asset.version.isNotBlank()) {
                                    Spacer(modifier = Modifier.height(8.dp))
                                    Surface(
                                        shape = RoundedCornerShape(8.dp),
                                        color = AbyssSurface,
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        LtrTechText(
                                            text = "${asset.vendor.ifBlank { "?" }} : ${asset.product.ifBlank { "?" }} : ${asset.version.ifBlank { "?" }}",
                                            color = TealSecondary,
                                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 7.dp)
                                        )
                                    }
                                }
                                if (asset.notes.isNotBlank()) {
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Text(asset.notes, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                                }
                            }
                        }
                    }
                }

                1 -> {
                    // Unified Correlation Graph Summary
                    item {
                        CyberCard(borderColor = TealSecondary.copy(alpha = 0.35f)) {
                            SectionHeader(
                                title = "ملخص محرك ربط الأدلة الموحّد",
                                icon = Icons.Outlined.Hub,
                                subtitle = "تحديد الهوية واكتشاف التعارضات محلياً"
                            )
                            Spacer(modifier = Modifier.height(10.dp))
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                StatusPill(
                                    label = "الثقة: ${unifiedSummary.averageConfidence}%",
                                    color = TealSecondary,
                                    containerColor = TealContainer,
                                    modifier = Modifier.weight(1f)
                                )
                                StatusPill(
                                    label = "تعارضات: ${unifiedSummary.totalConflicts}",
                                    color = if (unifiedSummary.totalConflicts > 0) AmberSoft else EmeraldSoft,
                                    containerColor = if (unifiedSummary.totalConflicts > 0) AmberContainer else EmeraldContainer,
                                    modifier = Modifier.weight(1f)
                                )
                                StatusPill(
                                    label = "غير مرتبط: ${unifiedSummary.orphanEvidenceCount}",
                                    color = CyanPulse,
                                    containerColor = CyanContainer,
                                    modifier = Modifier.weight(1f)
                                )
                            }
                        }
                    }

                    // Correlated Asset Cards
                    if (unifiedSummary.correlations.isNotEmpty()) {
                        items(unifiedSummary.correlations, key = { "corr_${it.asset.id}" }) { corr ->
                            CyberCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(corr.asset.name, style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                                    Text(
                                        "${corr.overallConfidence}% ثقة",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = if (corr.overallConfidence >= 70) EmeraldSoft else AmberSoft,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Spacer(modifier = Modifier.height(6.dp))
                                LinearProgressIndicator(
                                    progress = { corr.overallConfidence / 100f },
                                    modifier = Modifier.fillMaxWidth().height(5.dp).clip(RoundedCornerShape(4.dp)),
                                    color = if (corr.conflicts.isNotEmpty()) AmberSoft else CyanPulse,
                                    trackColor = AbyssSurface
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                LtrTechText(
                                    text = "Identity: ${corr.resolvedVendor.ifBlank { "?" }}:${corr.resolvedProduct.ifBlank { "?" }}:${corr.resolvedVersion.ifBlank { "?" }} (${corr.linkedEvidenceCount} evidence)",
                                    color = TextSecondary
                                )
                                corr.conflicts.forEach { conflict ->
                                    Spacer(modifier = Modifier.height(6.dp))
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Icon(Icons.Outlined.WarningAmber, contentDescription = null, tint = AmberSoft, modifier = Modifier.size(15.dp))
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text(conflict, style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                                    }
                                }
                                corr.relationshipLinks.forEach { link ->
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text("↳ $link", style = MaterialTheme.typography.bodySmall, color = TealSecondary)
                                }
                            }
                        }
                    }

                    if (evidenceItems.isEmpty()) {
                        item {
                            EmptyStatePanel(
                                icon = Icons.Outlined.Hub,
                                title = stringResource(R.string.empty_evidence_title),
                                body = stringResource(R.string.empty_evidence_body),
                                action = {
                                    Button(
                                        onClick = { showAddEvidenceDialog = true },
                                        colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
                                    ) {
                                        Icon(Icons.Outlined.Add, contentDescription = null, modifier = Modifier.size(18.dp))
                                        Spacer(modifier = Modifier.width(6.dp))
                                        Text("تسجيل دليل تقني", style = MaterialTheme.typography.labelLarge)
                                    }
                                }
                            )
                        }
                    } else {
                        items(evidenceItems, key = { "ev_${it.id}" }) { ev ->
                            CyberCard {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                                        StatusPill(ev.category, TealSecondary, TealContainer, showDot = false)
                                        Spacer(modifier = Modifier.width(8.dp))
                                        Text(ev.indicatorKey, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                                    }
                                    IconButton(onClick = { onDeleteEvidence(ev.id) }) {
                                        Icon(Icons.Outlined.DeleteOutline, contentDescription = stringResource(R.string.cd_delete), tint = TextSecondary)
                                    }
                                }
                                Spacer(modifier = Modifier.height(6.dp))
                                LtrTechText(text = ev.observedValue, color = CyanPulse)
                                if (ev.extractedProduct.isNotBlank()) {
                                    Spacer(modifier = Modifier.height(4.dp))
                                    Text(
                                        text = "هوية مستخرجة: ${ev.extractedVendor.ifBlank { "?" }}:${ev.extractedProduct}:${ev.extractedVersion.ifBlank { "?" }} · الثقة ${ev.confidence}%",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = EmeraldSoft
                                    )
                                }
                            }
                        }
                    }
                }

                2 -> {
                    item {
                        NetworkDiagnosticsTab(
                            snapshot = networkSnapshot,
                            dnsResult = dnsResult,
                            isDnsLoading = isDnsLoading,
                            portScanResult = portScanResult,
                            isPortScanning = isPortScanning,
                            webFingerprintResult = webFingerprintResult,
                            isWebFingerprinting = isWebFingerprinting,
                            onRefresh = onRefreshNetwork,
                            onLookupDns = onLookupDns,
                            onRunPortScan = onRunPortScan,
                            onSavePortEvidence = onSavePortEvidence,
                            onRunWebFingerprint = onRunWebFingerprint,
                            onSaveWebEvidence = onSaveWebEvidence
                        )
                    }
                }
            }
        }

        // FAB for Assets or Evidence tabs
        if (subTab == 0 || subTab == 1) {
            FloatingActionButton(
                onClick = {
                    if (subTab == 0) showAddAssetDialog = true else showAddEvidenceDialog = true
                },
                containerColor = CyanPulse,
                contentColor = OnCyanDark,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(18.dp)
                    .testTag(if (subTab == 0) "add_asset_fab" else "add_evidence_fab")
            ) {
                Icon(Icons.Outlined.Add, contentDescription = stringResource(R.string.cd_add))
            }
        }
    }

    if (showAddAssetDialog) {
        AddAssetDialog(
            onDismiss = { showAddAssetDialog = false },
            onSave = { name, target, type, vendor, product, version, cpe, notes ->
                onAddAsset(name, target, type, vendor, product, version, cpe, notes)
                showAddAssetDialog = false
            }
        )
    }

    if (showAddEvidenceDialog) {
        AddEvidenceDialog(
            assets = assets,
            onDismiss = { showAddEvidenceDialog = false },
            onSave = { asset, category, key, value, notes ->
                onAddEvidence(asset, category, key, value, notes)
                showAddEvidenceDialog = false
            }
        )
    }
}

@Composable
private fun NetworkDiagnosticsTab(
    snapshot: NetworkSnapshot,
    dnsResult: DnsLookupResult?,
    isDnsLoading: Boolean,
    portScanResult: PortScanResult?,
    isPortScanning: Boolean,
    webFingerprintResult: WebFingerprintResult?,
    isWebFingerprinting: Boolean,
    onRefresh: () -> Unit,
    onLookupDns: (String) -> Unit,
    onRunPortScan: (String, String) -> Unit,
    onSavePortEvidence: (String, PortFinding) -> Unit,
    onRunWebFingerprint: (String) -> Unit,
    onSaveWebEvidence: (WebFingerprintResult) -> Unit
) {
    var hostInput by remember { mutableStateOf("") }
    var portsInput by remember { mutableStateOf("") }
    var webUrlInput by remember { mutableStateOf("") }
    var isAuthorizedConfirmed by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        CyberCard(
            borderColor = if (snapshot.isConnected) EmeraldSoft.copy(alpha = 0.4f) else AmberSoft.copy(alpha = 0.4f)
        ) {
            SectionHeader(
                title = "حالة الاتصال والشبكة المحلية",
                icon = Icons.Outlined.Wifi,
                subtitle = "قراءة آمنة عبر ConnectivityManager و LinkProperties",
                trailing = {
                    IconButton(onClick = onRefresh, modifier = Modifier.testTag("network_refresh_button")) {
                        Icon(Icons.Outlined.Refresh, contentDescription = stringResource(R.string.cd_refresh_status), tint = CyanPulse)
                    }
                }
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                StatusPill(
                    label = snapshot.transportLabel,
                    color = if (snapshot.isConnected) EmeraldSoft else AmberSoft,
                    containerColor = if (snapshot.isConnected) EmeraldContainer else AmberContainer
                )
                if (snapshot.isVpnActive) {
                    StatusPill("VPN نشط", CyanPulse, CyanContainer)
                }
                if (snapshot.isValidated) {
                    StatusPill("اتصال مُتحقق", TealSecondary, TealContainer)
                }
            }
            Spacer(modifier = Modifier.height(12.dp))
            NetRow("Interface", snapshot.interfaceName)
            Spacer(modifier = Modifier.height(6.dp))
            NetRow("IPv4", snapshot.localIpv4.joinToString(", ").ifBlank { "-" })
            Spacer(modifier = Modifier.height(6.dp))
            NetRow("IPv6", snapshot.localIpv6.firstOrNull() ?: "-")
            Spacer(modifier = Modifier.height(6.dp))
            NetRow("DNS Servers", snapshot.dnsServers.joinToString(", ").ifBlank { "-" })
            Spacer(modifier = Modifier.height(6.dp))
            NetRow("MTU", if (snapshot.mtu > 0) snapshot.mtu.toString() else "-")
            Spacer(modifier = Modifier.height(6.dp))
            NetRow("Bandwidth ↓/↑", "${snapshot.downstreamKbps / 1000} / ${snapshot.upstreamKbps / 1000} Mbps")
        }

        // Authorization Gate
        CyberCard(borderColor = if (isAuthorizedConfirmed) EmeraldSoft.copy(alpha = 0.4f) else AmberSoft.copy(alpha = 0.45f)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = isAuthorizedConfirmed,
                    onCheckedChange = { isAuthorizedConfirmed = it },
                    colors = CheckboxDefaults.colors(checkedColor = CyanPulse, uncheckedColor = AmberSoft)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(
                    text = "أقرّ بأنني أملك تصريحاً صريحاً لفحص الهدف المحدد (مختبر أو نطاق مملوك). الفحص يتم محلياً عبر Kotlin Sockets/HTTP/TLS فقط دون ثنائيات Nmap/Nikto.",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextPrimary
                )
            }
        }

        // DNS & TCP Port Scanner Card
        CyberCard {
            SectionHeader(
                title = "تحليل DNS وفحص المنافذ المصرّح به",
                icon = Icons.Outlined.Lan,
                subtitle = "فحص TCP محافظ (حتى 64 منفذاً) مع قراءة Banner سلبي"
            )
            Spacer(modifier = Modifier.height(10.dp))
            CyberTextField(
                value = hostInput,
                onValueChange = { hostInput = it },
                label = "النطاق أو عنوان IP",
                placeholder = "lab.local أو 192.168.1.1"
            )
            Spacer(modifier = Modifier.height(8.dp))
            CyberTextField(
                value = portsInput,
                onValueChange = { portsInput = it },
                label = "المنافذ (اختياري — الافتراضي 22 منفذاً شائعاً)",
                placeholder = "22,80,443,8080 أو 8000-8020"
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onLookupDns(hostInput) },
                    enabled = !isDnsLoading && hostInput.isNotBlank(),
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("dns_lookup_button"),
                    colors = ButtonDefaults.buttonColors(containerColor = CyanContainer, contentColor = CyanPulse)
                ) {
                    if (isDnsLoading) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = CyanPulse, strokeWidth = 2.dp)
                    } else {
                        Text("تحليل DNS", style = MaterialTheme.typography.labelLarge)
                    }
                }
                Button(
                    onClick = { onRunPortScan(hostInput, portsInput) },
                    enabled = isAuthorizedConfirmed && !isPortScanning && hostInput.isNotBlank(),
                    modifier = Modifier
                        .weight(1f)
                        .height(48.dp)
                        .testTag("port_scan_button"),
                    colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
                ) {
                    if (isPortScanning) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), color = OnCyanDark, strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("فحص المنافذ", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }

            dnsResult?.let { res ->
                Spacer(modifier = Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (res.error != null) CrimsonContainer else AbyssSurface,
                    border = BorderStroke(1.dp, if (res.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp)) {
                        LtrTechText(text = "DNS: ${res.host} (${res.latencyMs} ms)", color = CyanPulse)
                        Spacer(modifier = Modifier.height(4.dp))
                        if (res.error != null) {
                            Text(res.error, style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                        } else if (res.addresses.isEmpty()) {
                            Text("لم يتم إرجاع أي عناوين.", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                        } else {
                            res.addresses.forEach { ip ->
                                LtrTechText(text = "→ $ip", color = EmeraldSoft)
                            }
                        }
                    }
                }
            }

            portScanResult?.let { scan ->
                Spacer(modifier = Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (scan.error != null) CrimsonContainer else AbyssSurface,
                    border = BorderStroke(1.dp, if (scan.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = if (scan.error != null) {
                                scan.error
                            } else {
                                "فحص ${scan.host} (${scan.resolvedIp}): ${scan.openFindings.size} منفذ مفتوح من ${scan.scannedCount} خلال ${scan.durationMs}ms"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = if (scan.error != null) CrimsonSoft else EmeraldSoft,
                            fontWeight = FontWeight.Bold
                        )
                        scan.openFindings.forEach { pf ->
                            Surface(
                                shape = RoundedCornerShape(8.dp),
                                color = CardSurface,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 10.dp, vertical = 8.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        LtrTechText(text = "TCP/${pf.port} · ${pf.serviceName} (${pf.latencyMs}ms)", color = CyanPulse)
                                        if (pf.banner.isNotBlank()) {
                                            Text(pf.banner, style = MaterialTheme.typography.bodySmall, color = TextSecondary, maxLines = 2)
                                        }
                                        if (pf.extractedProduct.isNotBlank()) {
                                            Text(
                                                text = "هوية: ${pf.extractedVendor.ifBlank { "?" }}:${pf.extractedProduct}:${pf.extractedVersion.ifBlank { "?" }}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = EmeraldSoft
                                            )
                                        }
                                    }
                                    TextButton(onClick = { onSavePortEvidence(scan.host, pf) }) {
                                        Text("حفظ كدليل", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // HTTP/TLS Web Fingerprinting Card
        CyberCard {
            SectionHeader(
                title = "بصمة الويب ورؤوس الأمان وTLS",
                icon = Icons.Outlined.Dns,
                subtitle = "فحص HTTP/HTTPS قياسي لاكتشاف Server وCMS ورؤوس الحماية"
            )
            Spacer(modifier = Modifier.height(10.dp))
            CyberTextField(
                value = webUrlInput,
                onValueChange = { webUrlInput = it },
                label = "رابط الهدف (HTTP / HTTPS)",
                placeholder = "https://example.com"
            )
            Spacer(modifier = Modifier.height(10.dp))
            Button(
                onClick = { onRunWebFingerprint(webUrlInput) },
                enabled = isAuthorizedConfirmed && !isWebFingerprinting && webUrlInput.isNotBlank(),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .testTag("web_fingerprint_button"),
                colors = ButtonDefaults.buttonColors(containerColor = TealSecondary, contentColor = OnCyanDark)
            ) {
                if (isWebFingerprinting) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), color = OnCyanDark, strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("تحليل بصمة الويب", style = MaterialTheme.typography.labelLarge)
                }
            }

            webFingerprintResult?.let { fp ->
                Spacer(modifier = Modifier.height(10.dp))
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = if (fp.error != null) CrimsonContainer else AbyssSurface,
                    border = BorderStroke(1.dp, if (fp.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (fp.error != null) {
                            Text(fp.error, style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                LtrTechText(text = "HTTP ${fp.statusCode} · ${fp.latencyMs}ms", color = EmeraldSoft)
                                TextButton(onClick = { onSaveWebEvidence(fp) }) {
                                    Text("حفظ كأدلة", style = MaterialTheme.typography.labelSmall, color = CyanPulse)
                                }
                            }
                            if (fp.serverHeader.isNotBlank()) NetRow("Server", fp.serverHeader)
                            if (fp.poweredByHeader.isNotBlank()) NetRow("X-Powered-By", fp.poweredByHeader)

                            fp.tlsInfo?.let { tls ->
                                Text(
                                    text = "TLS: حتى ${tls.validUntil} (${if (tls.isExpired) "منتهية!" else "صالحة"}) · ${tls.cipherSuite}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (tls.isExpired) CrimsonSoft else CyanPulse
                                )
                            }

                            if (fp.detectedTech.isNotEmpty()) {
                                Text("التقنيات المرصودة:", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                                fp.detectedTech.forEach { t ->
                                    Text("• ${t.name} (${t.confidence}%) — ${t.evidence}", style = MaterialTheme.typography.bodySmall, color = TealSecondary)
                                }
                            }

                            val missingCount = fp.securityHeaders.count { !it.present }
                            Text(
                                text = "رؤوس الأمان المفقودة: $missingCount / ${fp.securityHeaders.size}",
                                style = MaterialTheme.typography.labelMedium,
                                color = if (missingCount > 0) AmberSoft else EmeraldSoft
                            )
                            fp.securityHeaders.forEach { h ->
                                Text(
                                    text = "${if (h.present) "✓" else "✗"} ${h.name}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (h.present) EmeraldSoft else AmberSoft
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
private fun NetRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(AbyssSurface)
            .padding(horizontal = 10.dp, vertical = 7.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        LtrTechText(text = label, color = TextSecondary)
        Spacer(modifier = Modifier.width(8.dp))
        LtrTechText(text = value, color = TextPrimary, maxLines = 1, modifier = Modifier.weight(1f, fill = false))
    }
}

@Composable
private fun AddAssetDialog(
    onDismiss: () -> Unit,
    onSave: (String, String, String, String, String, String, String, String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var target by remember { mutableStateOf("") }
    var type by remember { mutableStateOf("WEB_APP") }
    var vendor by remember { mutableStateOf("") }
    var product by remember { mutableStateOf("") }
    var version by remember { mutableStateOf("") }
    var cpe by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = DeckSurface,
        title = { Text("إضافة أصل مصرّح به", color = TextPrimary) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("WEB_APP", "HOST", "DEVICE", "SERVICE").forEach { t ->
                        FilterChip(
                            selected = type == t,
                            onClick = { type = t },
                            label = { Text(t, style = MaterialTheme.typography.labelSmall) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyanContainer,
                                selectedLabelColor = CyanPulse
                            )
                        )
                    }
                }
                CyberTextField(name, { name = it }, "اسم الأصل *", "بوابة المختبر")
                CyberTextField(target, { target = it }, "المعرّف / النطاق", "lab.local")
                CyberTextField(vendor, { vendor = it }, "المورّد", "nginx")
                CyberTextField(product, { product = it }, "المنتج", "nginx")
                CyberTextField(version, { version = it }, "الإصدار", "1.24.0")
                CyberTextField(cpe, { cpe = it }, "CPE (اختياري)", "cpe:2.3:a:...")
                CyberTextField(notes, { notes = it }, "ملاحظات", "اختبار داخلي مصرّح به")
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(name, target, type, vendor, product, version, cpe, notes) },
                enabled = name.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
            ) {
                Text("حفظ")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("إلغاء", color = TextSecondary)
            }
        }
    )
}

@Composable
private fun AddEvidenceDialog(
    assets: List<AssetEntity>,
    onDismiss: () -> Unit,
    onSave: (AssetEntity?, String, String, String, String) -> Unit
) {
    var selectedAsset by remember { mutableStateOf<AssetEntity?>(assets.firstOrNull()) }
    var category by remember { mutableStateOf("HEADER") }
    var key by remember { mutableStateOf("Server") }
    var value by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = DeckSurface,
        title = { Text("تسجيل دليل تقني", color = TextPrimary) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (assets.isNotEmpty()) {
                    Text("ربط بأصل:", style = MaterialTheme.typography.labelMedium, color = TextSecondary)
                    Row(
                        modifier = Modifier.horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        assets.forEach { a ->
                            FilterChip(
                                selected = selectedAsset?.id == a.id,
                                onClick = { selectedAsset = if (selectedAsset?.id == a.id) null else a },
                                label = { Text(a.name, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = CyanContainer,
                                    selectedLabelColor = CyanPulse
                                )
                            )
                        }
                    }
                }
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    listOf("HEADER", "BANNER", "CERTIFICATE", "VERSION", "CONFIG").forEach { c ->
                        FilterChip(
                            selected = category == c,
                            onClick = { category = c },
                            label = { Text(c, style = MaterialTheme.typography.labelSmall) },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = TealContainer,
                                selectedLabelColor = TealSecondary
                            )
                        )
                    }
                }
                CyberTextField(key, { key = it }, "المفتاح التقني", "Server / X-Powered-By")
                CyberTextField(value, { value = it }, "القيمة المرصودة *", "nginx/1.24.0 أو cpe:2.3:...")
                CyberTextField(notes, { notes = it }, "ملاحظات", "تم رصده خلال المراجعة")
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(selectedAsset, category, key, value, notes) },
                enabled = value.isNotBlank(),
                colors = ButtonDefaults.buttonColors(containerColor = CyanPulse, contentColor = OnCyanDark)
            ) {
                Text("حفظ واستخراج الهوية")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("إلغاء", color = TextSecondary)
            }
        }
    )
}
