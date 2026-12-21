package com.example.ui.screens

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.AddCircleOutline
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.Stop
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.domain.network.DiscoveredHost
import com.example.domain.network.LanDiscoveryResult
import com.example.domain.network.LocalHostDiscovery
import com.example.domain.scanner.MultiStageScanState
import com.example.domain.scheduler.AuditScheduleConfig
import com.example.domain.scheduler.ScheduledAuditRecord
import com.example.ui.components.CyberCard
import com.example.ui.components.LtrTechText
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.TealContainer
import com.example.ui.theme.TealSecondary
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun LanDiscoveryCard(
    suggestedLocalIp: String,
    isAuthorized: Boolean,
    isDiscovering: Boolean,
    progress: Pair<Int, Int>,
    result: LanDiscoveryResult?,
    onStartDiscovery: (prefix: String) -> Unit,
    onCancelDiscovery: () -> Unit,
    onSelectTarget: (ip: String) -> Unit,
    onSaveHostAsAsset: (DiscoveredHost) -> Unit
) {
    val defaultPrefix = remember(suggestedLocalIp) {
        LocalHostDiscovery.extractPrivatePrefix(suggestedLocalIp) ?: "192.168.1"
    }
    var prefixInput by remember(defaultPrefix) { mutableStateOf(defaultPrefix) }

    CyberCard(borderColor = TealSecondary.copy(alpha = 0.35f)) {
        SectionHeader(
            title = "اكتشاف الشبكة المحلية (Host Discovery)",
            icon = Icons.Outlined.Router,
            subtitle = "مقيّد بشبكات RFC1918 الخاصة فقط (حد /24)"
        )
        Spacer(modifier = Modifier.height(8.dp))
        CyberTextField(
            value = prefixInput,
            onValueChange = { prefixInput = it },
            label = "بادئة الشبكة المحلية (/24)",
            placeholder = "192.168.1"
        )
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Button(
                onClick = { onStartDiscovery(prefixInput) },
                enabled = isAuthorized && !isDiscovering && prefixInput.isNotBlank(),
                modifier = Modifier.weight(1f).height(48.dp).testTag("start_lan_discovery_button"),
                colors = ButtonDefaults.buttonColors(containerColor = TealSecondary, contentColor = OnCyanDark),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Outlined.Radar, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (isDiscovering) "جارٍ الاكتشاف..." else "اكتشاف الأجهزة", style = MaterialTheme.typography.labelLarge)
            }
            if (isDiscovering) {
                OutlinedButton(
                    onClick = onCancelDiscovery,
                    modifier = Modifier.height(48.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Icon(Icons.Outlined.Stop, contentDescription = null, tint = CrimsonSoft)
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("إيقاف", color = CrimsonSoft, style = MaterialTheme.typography.labelMedium)
                }
            }
        }
        if (!isAuthorized) {
            Spacer(modifier = Modifier.height(4.dp))
            Text("فعّل مربع التصريح أعلاه قبل بدء اكتشاف الشبكة المحلية.", style = MaterialTheme.typography.labelSmall, color = AmberSoft)
        }
        if (isDiscovering && progress.second > 0) {
            Spacer(modifier = Modifier.height(8.dp))
            val frac = (progress.first.toFloat() / progress.second.toFloat()).coerceIn(0f, 1f)
            LinearProgressIndicator(
                progress = { frac },
                modifier = Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(6.dp)),
                color = TealSecondary,
                trackColor = AbyssSurface
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text("تم فحص ${progress.first} / ${progress.second} عنوان محلي...", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
        }
        result?.let { res ->
            Spacer(modifier = Modifier.height(8.dp))
            if (res.error != null) {
                Text(res.error, style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
            } else {
                Text(
                    text = "اكتشف ${res.hosts.size} جهاز نشط ضمن ${res.subnetPrefix} (${res.durationMs}ms):",
                    style = MaterialTheme.typography.labelMedium,
                    color = EmeraldSoft
                )
                Spacer(modifier = Modifier.height(6.dp))
                if (res.hosts.isEmpty()) {
                    Text("لم تستجب أجهزة ضمن هذا النطاق.", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                } else {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        res.hosts.forEach { host ->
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
                                        Column(modifier = Modifier.weight(1f)) {
                                            LtrTechText(
                                                text = host.ip + if (host.hostname.isNotBlank()) " (${host.hostname})" else "",
                                                color = CyanPulse
                                            )
                                            Text(host.deviceHint, style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                                        }
                                        Row {
                                            TextButton(
                                                onClick = { onSelectTarget(host.ip) },
                                                enabled = isAuthorized
                                            ) {
                                                Icon(Icons.Outlined.Radar, contentDescription = null, modifier = Modifier.size(14.dp), tint = if (isAuthorized) CyanPulse else TextSecondary)
                                                Spacer(modifier = Modifier.width(3.dp))
                                                Text("فحص الآن", style = MaterialTheme.typography.labelSmall, color = if (isAuthorized) CyanPulse else TextSecondary)
                                            }
                                            TextButton(onClick = { onSaveHostAsAsset(host) }) {
                                                Icon(Icons.Outlined.AddCircleOutline, contentDescription = null, modifier = Modifier.size(14.dp), tint = EmeraldSoft)
                                                Spacer(modifier = Modifier.width(3.dp))
                                                Text("أصل", style = MaterialTheme.typography.labelSmall, color = EmeraldSoft)
                                            }
                                        }
                                    }
                                    if (host.openPorts.isNotEmpty()) {
                                        Text(
                                            text = "منافذ مستجيبة: ${host.openPorts.joinToString(", ")}",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = TealSecondary
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        var macInput by remember { mutableStateOf("") }
        val macVendor = remember(macInput) {
            com.example.domain.network.OuiVendorLookup.lookupVendor(macInput)
        }
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = "تحديد مُصنّع MAC (OUI محلياً): يقيد Android 11+ قراءة جدول ARP تلقائياً بدون صلاحيات root.",
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary
        )
        Spacer(modifier = Modifier.height(4.dp))
        CyberTextField(
            value = macInput,
            onValueChange = { macInput = it },
            label = "عنوان MAC اختياري (من لوحة الراوتر)",
            placeholder = "DC:A6:32:11:22:33"
        )
        if (macInput.trim().length >= 6) {
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = if (macVendor != null) "المُصنّع المحتمل: $macVendor" else "البادئة غير مدرجة في القاعدة المحلية المصغرة.",
                style = MaterialTheme.typography.bodySmall,
                color = if (macVendor != null) EmeraldSoft else TextSecondary
            )
        }
    }
}

private data class MapNode(
    val label: String,
    val color: Color
)

@Composable
fun NetworkMapperCard(
    scanState: MultiStageScanState,
    lanResult: LanDiscoveryResult?
) {
    val nodes = remember(scanState, lanResult) {
        val list = mutableListOf<MapNode>()
        lanResult?.hosts?.take(6)?.forEach { h ->
            list.add(MapNode(h.ip.substringAfterLast('.').let { ".$it (${h.openPorts.size})" }, TealSecondary))
        }
        scanState.portResult?.openFindings?.take(6)?.forEach { pf ->
            list.add(MapNode("TCP/${pf.port}", CyanPulse))
        }
        scanState.udpResult?.findings?.filter { it.reachable }?.take(4)?.forEach { uf ->
            list.add(MapNode("UDP/${uf.port}", EmeraldSoft))
        }
        if (scanState.tlsResult != null && scanState.tlsResult.error == null) {
            list.add(MapNode(scanState.tlsResult.protocol, if (scanState.tlsResult.isExpired) CrimsonSoft else EmeraldSoft))
        }
        if (scanState.dnsResult != null && scanState.dnsResult.error == null) {
            list.add(MapNode("DNS:${scanState.dnsResult.aRecords.size + scanState.dnsResult.aaaaRecords.size}", AmberSoft))
        }
        list.take(10)
    }

    if (nodes.isEmpty()) return

    val centerLabel = when {
        scanState.target.isNotBlank() -> scanState.target
        !lanResult?.subnetPrefix.isNullOrBlank() -> lanResult?.subnetPrefix.orEmpty()
        else -> "LAN"
    }

    CyberCard(borderColor = HairlineBorder) {
        SectionHeader(
            title = "خريطة العلاقات (Network Mapper)",
            icon = Icons.Outlined.Hub,
            subtitle = "تمثيل بصري للأصل والمنافذ والخدمات المكتشفة"
        )
        Spacer(modifier = Modifier.height(8.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(172.dp)
        ) {
            val center = Offset(size.width / 2f, size.height / 2f)
            val rx = size.width * 0.36f
            val ry = size.height * 0.35f
            val dash = PathEffect.dashPathEffect(floatArrayOf(8f, 6f), 0f)

            // Subtle orbit ellipse
            drawOval(
                color = HairlineBorder.copy(alpha = 0.6f),
                topLeft = Offset(center.x - rx, center.y - ry),
                size = androidx.compose.ui.geometry.Size(rx * 2f, ry * 2f),
                style = Stroke(width = 1.5f, pathEffect = dash)
            )

            nodes.forEachIndexed { idx, node ->
                val angle = (2.0 * PI * idx / nodes.size) - (PI / 2.0)
                val pos = Offset(
                    x = center.x + (rx * cos(angle)).toFloat(),
                    y = center.y + (ry * sin(angle)).toFloat()
                )
                drawLine(
                    color = node.color.copy(alpha = 0.55f),
                    start = center,
                    end = pos,
                    strokeWidth = 2.5f
                )
                drawCircle(
                    color = node.color.copy(alpha = 0.25f),
                    radius = 16f,
                    center = pos
                )
                drawCircle(
                    color = node.color,
                    radius = 8f,
                    center = pos
                )
            }

            // Center hub node
            drawCircle(color = CyanPulse.copy(alpha = 0.22f), radius = 26f, center = center)
            drawCircle(color = CyanPulse, radius = 14f, center = center)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text("العقدة المركزية: $centerLabel", style = MaterialTheme.typography.labelMedium, color = CyanPulse)
        Spacer(modifier = Modifier.height(4.dp))
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            nodes.forEach { n ->
                StatusPill(n.label, n.color, SlateContainer, showDot = true)
            }
        }
    }
}

@Composable
fun ScheduledAuditCard(
    currentTarget: String,
    isAuthorized: Boolean,
    config: AuditScheduleConfig,
    history: List<ScheduledAuditRecord>,
    onSchedule: (target: String, intervalHours: Long, unmeteredOnly: Boolean) -> Unit,
    onCancel: () -> Unit,
    onClearHistory: () -> Unit
) {
    var schedTarget by remember(config.target, currentTarget) {
        mutableStateOf(config.target.ifBlank { currentTarget })
    }
    var selectedHours by remember(config.intervalHours) {
        mutableLongStateOf(if (config.intervalHours >= 168L) 168L else 24L)
    }
    var unmeteredOnly by remember(config.unmeteredOnly) {
        mutableStateOf(config.unmeteredOnly)
    }
    val df = remember { SimpleDateFormat("MM-dd HH:mm", Locale.US) }

    CyberCard(borderColor = if (config.enabled) EmeraldSoft.copy(alpha = 0.4f) else HairlineBorder) {
        SectionHeader(
            title = "جدولة الفحص الدوري (WorkManager)",
            icon = Icons.Outlined.Schedule,
            subtitle = if (config.enabled) {
                "نشط على ${config.target} كل ${if (config.intervalHours >= 168L) "أسبوع" else "24 ساعة"}${if (config.unmeteredOnly) " · Wi-Fi فقط" else ""}"
            } else {
                "تدقيق خلفي خفيف (TLS + رؤوس HTTP + DNS محلي · بطارية منخفضة آمنة)"
            }
        )
        Spacer(modifier = Modifier.height(8.dp))
        CyberTextField(schedTarget, { schedTarget = it }, "هدف التدقيق الدوري المصرّح به", "example.com")
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = selectedHours == 24L,
                onClick = { selectedHours = 24L },
                label = { Text("يومياً (24h)", style = MaterialTheme.typography.labelMedium) },
                colors = FilterChipDefaults.filterChipColors(selectedContainerColor = CyanContainer, selectedLabelColor = CyanPulse)
            )
            FilterChip(
                selected = selectedHours == 168L,
                onClick = { selectedHours = 168L },
                label = { Text("أسبوعياً (7d)", style = MaterialTheme.typography.labelMedium) },
                colors = FilterChipDefaults.filterChipColors(selectedContainerColor = TealContainer, selectedLabelColor = TealSecondary)
            )
            FilterChip(
                selected = unmeteredOnly,
                onClick = { unmeteredOnly = !unmeteredOnly },
                label = { Text("Wi-Fi فقط", style = MaterialTheme.typography.labelMedium) },
                colors = FilterChipDefaults.filterChipColors(selectedContainerColor = EmeraldContainer, selectedLabelColor = EmeraldSoft)
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = { onSchedule(schedTarget, selectedHours, unmeteredOnly) },
                enabled = isAuthorized && schedTarget.isNotBlank(),
                modifier = Modifier.weight(1f).height(48.dp).testTag("schedule_audit_button"),
                colors = ButtonDefaults.buttonColors(containerColor = EmeraldSoft, contentColor = OnCyanDark),
                shape = RoundedCornerShape(10.dp)
            ) {
                Icon(Icons.Outlined.Schedule, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(if (config.enabled) "تحديث الجدولة" else "تفعيل الجدولة", style = MaterialTheme.typography.labelLarge)
            }
            if (config.enabled) {
                OutlinedButton(
                    onClick = onCancel,
                    modifier = Modifier.height(48.dp),
                    shape = RoundedCornerShape(10.dp)
                ) {
                    Text("إلغاء", color = CrimsonSoft, style = MaterialTheme.typography.labelMedium)
                }
            }
        }
        if (history.isNotEmpty()) {
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("سجل الفحوصات المجدولة (${history.size}):", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                TextButton(onClick = onClearHistory) {
                    Icon(Icons.Outlined.DeleteOutline, contentDescription = null, modifier = Modifier.size(15.dp), tint = TextSecondary)
                    Spacer(modifier = Modifier.width(3.dp))
                    Text("مسح", style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                }
            }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                history.take(5).forEach { rec ->
                    Surface(shape = RoundedCornerShape(8.dp), color = AbyssSurface, modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(8.dp)) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                LtrTechText(rec.target, color = if (rec.ok) EmeraldSoft else AmberSoft)
                                Text(df.format(Date(rec.timestamp)), style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                            }
                            Text(rec.summary, style = MaterialTheme.typography.bodySmall, color = TextSecondary, fontWeight = FontWeight.Normal)
                        }
                    }
                }
            }
        }
    }
}
