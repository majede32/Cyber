package com.example.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Lan
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.example.domain.network.DnsAnalysisResult
import com.example.domain.network.PortFinding
import com.example.domain.network.PortScanResult
import com.example.domain.network.TlsAnalysisResult
import com.example.domain.network.UdpMultiScanResult
import com.example.domain.network.UdpPortState
import com.example.domain.network.WebFingerprintResult
import com.example.ui.components.CyberCard
import com.example.ui.components.LtrTechText
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TealSecondary
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.font.FontWeight
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.risk.RiskPostureReport
import com.example.domain.scanner.MultiStageScanState
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.TealContainer
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun ScanExecutiveSummaryCard(
    scanState: MultiStageScanState,
    riskReport: RiskPostureReport
) {
    val postureColor = when {
        riskReport.score >= 80 -> EmeraldSoft
        riskReport.score >= 55 -> AmberSoft
        else -> CrimsonSoft
    }
    val postureBg = when {
        riskReport.score >= 80 -> EmeraldContainer
        riskReport.score >= 55 -> AmberContainer
        else -> CrimsonContainer
    }
    val shortTarget = remember(scanState.target) {
        AuthorizedSecurityScanner.shortenUrlForDisplay(scanState.target, maxLen = 38)
    }
    val tcpOpen = scanState.portResult?.openFindings?.size
    val udpOpen = scanState.udpResult?.findings?.count { it.reachable }
    val httpStatus = scanState.webResult?.takeIf { it.error == null }?.statusCode
    val tlsProto = scanState.tlsResult?.takeIf { it.error == null }?.protocol
    val cdnName = scanState.webResult?.behindCdnProvider.orEmpty()
    val topTech = scanState.webResult?.detectedTech?.take(3).orEmpty()

    CyberCard(borderColor = postureColor.copy(alpha = 0.45f)) {
        SectionHeader(
            title = "ملخص النتيجة الفوري",
            icon = Icons.Outlined.Shield,
            subtitle = shortTarget
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "${riskReport.score} / 100",
                    style = MaterialTheme.typography.headlineSmall,
                    color = postureColor,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "${riskReport.findings.size} ملاحظة · ${riskReport.riskLevelLabelAr}",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
            }
            StatusPill(
                label = riskReport.riskLevelLabelAr,
                color = postureColor,
                containerColor = postureBg
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            StatusPill("TCP: ${tcpOpen ?: "—"}", CyanPulse, CyanContainer, showDot = false)
            StatusPill("UDP: ${udpOpen ?: "—"}", TealSecondary, TealContainer, showDot = false)
            StatusPill("HTTP: ${httpStatus ?: "—"}", if (httpStatus != null && httpStatus in 200..399) EmeraldSoft else AmberSoft, SlateContainer, showDot = false)
            StatusPill("TLS: ${tlsProto ?: "—"}", if (tlsProto != null) EmeraldSoft else SlateNoMatch, SlateContainer, showDot = false)
        }
        if (topTech.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                topTech.forEach { t ->
                    StatusPill(
                        label = "${t.name} (${t.confidence}%)",
                        color = if (t.name.contains("Cloudflare", true) || t.name.contains("TikTak", true)) CyanPulse else TealSecondary,
                        containerColor = AbyssSurface,
                        showDot = true
                    )
                }
            }
        }
        if (cdnName.isNotBlank()) {
            Spacer(modifier = Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = CyanContainer.copy(alpha = 0.55f),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    androidx.compose.material3.Icon(
                        imageVector = Icons.Outlined.Cloud,
                        contentDescription = null,
                        tint = CyanPulse
                    )
                    Text(
                        text = "الموقع خلف شبكة CDN/WAF ($cdnName): المنافذ المفتوحة وعنوان IP قد تعود لخادم الحافة وليس للخادم الأصلي.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextPrimary
                    )
                }
            }
        }
    }
}

@Composable
fun UdpScanResultCard(udp: UdpMultiScanResult) {
    CyberCard(borderColor = if (udp.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
        SectionHeader(
            title = "نتائج فحص UDP وتصنيف الحالة",
            icon = Icons.Outlined.Hub,
            subtitle = if (udp.error != null) udp.error else "${udp.findings.count { it.reachable }}/${udp.findings.size} مفتوح · ${udp.resolvedIp} · ${udp.durationMs}ms"
        )
        if (udp.error == null) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                udp.findings.forEach { uf ->
                    val (pillColor, pillBg) = when (uf.state) {
                        UdpPortState.OPEN -> EmeraldSoft to EmeraldContainer
                        UdpPortState.CLOSED -> SlateNoMatch to SlateContainer
                        UdpPortState.OPEN_OR_FILTERED -> AmberSoft to AmberContainer
                        UdpPortState.NO_RESPONSE -> SlateNoMatch to SlateContainer
                        UdpPortState.ERROR -> CrimsonSoft to CrimsonContainer
                    }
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
                                    label = "${uf.state.labelAr} (${uf.latencyMs}ms)",
                                    color = pillColor,
                                    containerColor = pillBg,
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

@Composable
fun PortScanResultCard(
    ports: PortScanResult,
    onSavePortFinding: (host: String, finding: PortFinding) -> Unit,
    behindCdnProvider: String = ""
) {
    CyberCard(borderColor = if (ports.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
        SectionHeader(
            title = "نتائج فحص المنافذ والخدمات",
            icon = Icons.Outlined.Lan,
            subtitle = if (ports.error != null) ports.error else "${ports.openFindings.size} مفتوح من ${ports.scannedCount} · ${ports.resolvedIp} · ${ports.durationMs}ms"
        )
        if (ports.error == null) {
            if (behindCdnProvider.isNotBlank()) {
                Spacer(modifier = Modifier.height(8.dp))
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = AmberContainer.copy(alpha = 0.45f),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "ملاحظة CDN ($behindCdnProvider): قد تعود هذه المنافذ (مثل 80/443/8080/8443) لبروكسي الحافة وليس للخادم الأصلي.",
                        style = MaterialTheme.typography.bodySmall,
                        color = AmberSoft,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
            }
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun WebResultCard(web: WebFingerprintResult) {
    var showHiddenPaths by remember(web.finalUrl) { mutableStateOf(false) }

    CyberCard(borderColor = if (web.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
        SectionHeader(
            title = "بصمة الويب ورؤوس الأمان",
            icon = Icons.Outlined.Public,
            subtitle = if (web.error != null) web.error else "HTTP ${web.statusCode} · ${web.latencyMs}ms"
        )
        if (web.error == null) {
            Spacer(modifier = Modifier.height(8.dp))
            if (web.finalUrl.isNotBlank()) {
                LtrTechText("URL: ${AuthorizedSecurityScanner.shortenUrlForDisplay(web.finalUrl, maxLen = 48)}", color = TextSecondary)
            }
            if (web.serverHeader.isNotBlank()) LtrTechText("Server: ${web.serverHeader}", color = CyanPulse)
            if (web.poweredByHeader.isNotBlank()) LtrTechText("X-Powered-By: ${web.poweredByHeader}", color = TealSecondary)
            if (web.behindCdnProvider.isNotBlank()) {
                Spacer(modifier = Modifier.height(4.dp))
                StatusPill("CDN/WAF: ${web.behindCdnProvider}", CyanPulse, CyanContainer, showDot = true)
            }
            if (web.corsWildcard) {
                Spacer(modifier = Modifier.height(4.dp))
                if (web.corsAllowCredentials) {
                    StatusPill("CORS * + Credentials (عالي)", CrimsonSoft, CrimsonContainer, showDot = false)
                } else {
                    StatusPill("CORS عام (*) — مراجعة سياقية", CyanPulse, SlateContainer, showDot = false)
                }
            }
            web.redirectAudit?.takeIf { it.hops.isNotEmpty() }?.let { ra ->
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "سلسلة إعادة التوجيه (${ra.hops.size} قفزة):",
                    style = MaterialTheme.typography.labelMedium,
                    color = if (ra.hasHttpsDowngrade) CrimsonSoft else TextPrimary
                )
                if (ra.hasHttpsDowngrade) {
                    Text("⚠ تم رصد خفض من HTTPS إلى HTTP أثناء التوجيه!", style = MaterialTheme.typography.bodySmall, color = CrimsonSoft)
                }
                if (ra.hasCrossOriginRedirect) {
                    Text("• يتضمن إعادة توجيه إلى نطاق مختلف (Cross-Origin).", style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                }
                if (ra.tooManyRedirects) {
                    Text("• تجاوز الحد الأقصى لعدد القفزات (5).", style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                }
                if (ra.finalUrl.isNotBlank()) {
                    LtrTechText("Final: ${AuthorizedSecurityScanner.shortenUrlForDisplay(ra.finalUrl, maxLen = 48)}", color = TextSecondary)
                }
            }
            if (web.errorDisclosureHints.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Text("تلميحات أخطاء مكشوفة في HTML:", style = MaterialTheme.typography.labelMedium, color = AmberSoft)
                web.errorDisclosureHints.forEach { hint ->
                    Text("• $hint", style = MaterialTheme.typography.bodySmall, color = AmberSoft)
                }
            }
            if (web.detectedTech.isNotEmpty()) {
                Spacer(modifier = Modifier.height(8.dp))
                Text("الهوية والتقنيات المرصودة (${web.detectedTech.size}):", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                Spacer(modifier = Modifier.height(6.dp))
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    web.detectedTech.forEach { t ->
                        val isHighlight = t.name.contains("Cloudflare", true) || t.name.contains("TikTak", true)
                        StatusPill(
                            label = "${t.name} · ${t.confidence}%",
                            color = if (isHighlight) CyanPulse else TealSecondary,
                            containerColor = if (isHighlight) CyanContainer else AbyssSurface,
                            showDot = true
                        )
                    }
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
                    !h.present || h.weakReason.isNotBlank() -> AmberSoft
                    else -> EmeraldSoft
                }
                Text(text = note, style = MaterialTheme.typography.bodySmall, color = hdrColor)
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
                val visibleDefault = web.wellKnownChecks.filter { it.statusCode != 404 && it.statusCode != 0 }
                val hiddenCount = web.wellKnownChecks.size - visibleDefault.size
                val listToShow = if (showHiddenPaths) web.wellKnownChecks else visibleDefault
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "المسارات القياسية (${web.wellKnownChecks.count { it.accessible }} متاح من ${web.wellKnownChecks.size}):",
                        style = MaterialTheme.typography.labelMedium,
                        color = TextPrimary,
                        modifier = Modifier.weight(1f)
                    )
                    if (hiddenCount > 0) {
                        TextButton(onClick = { showHiddenPaths = !showHiddenPaths }) {
                            androidx.compose.material3.Icon(
                                imageVector = if (showHiddenPaths) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = null,
                                tint = CyanPulse
                            )
                            Text(
                                text = if (showHiddenPaths) " إخفاء 404" else " إظهار الكل (+$hiddenCount)",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyanPulse
                            )
                        }
                    }
                }
                if (listToShow.isEmpty()) {
                    Text(
                        text = "لا توجد مسارات متاحة أو مستجيبة حالياً (أُخفيت $hiddenCount مسار 404/غير متاح لتقليل الضوضاء).",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                } else {
                    listToShow.forEach { wk ->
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

@Composable
fun TlsResultCard(tls: TlsAnalysisResult) {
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

@Composable
fun DnsResultCard(dns: DnsAnalysisResult) {
    CyberCard(borderColor = if (dns.error != null) CrimsonSoft.copy(alpha = 0.4f) else HairlineBorder) {
        SectionHeader(
            title = "تحليل DNS (${if (dns.dohAvailable) "محلي + DoH" else "محلي"})",
            icon = Icons.Outlined.Dns,
            subtitle = if (dns.error != null) dns.error else "${dns.aRecords.size} A · ${dns.aaaaRecords.size} AAAA · ${dns.mxRecords.size} MX · ${dns.latencyMs}ms"
        )
        if (dns.error == null) {
            Spacer(modifier = Modifier.height(8.dp))
            if (dns.aRecords.isNotEmpty()) LtrTechText("A: ${dns.aRecords.joinToString(", ")}", color = EmeraldSoft)
            if (dns.aaaaRecords.isNotEmpty()) LtrTechText("AAAA: ${dns.aaaaRecords.take(3).joinToString(", ")}", color = CyanPulse)
            if (dns.cnameRecords.isNotEmpty()) LtrTechText("CNAME: ${dns.cnameRecords.take(3).joinToString(", ")}", color = TealSecondary)
            if (dns.nsRecords.isNotEmpty()) LtrTechText("NS: ${dns.nsRecords.take(3).joinToString(", ")}", color = TextSecondary)
            if (dns.mxRecords.isNotEmpty()) LtrTechText("MX: ${dns.mxRecords.take(3).joinToString(", ")}", color = TextSecondary)
            if (dns.dohAvailable) {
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
                        label = if (dns.dkimSelectorsFound.isNotEmpty()) "DKIM (${dns.dkimSelectorsFound.joinToString(",")})" else "DKIM غير مرصود",
                        color = if (dns.dkimSelectorsFound.isNotEmpty()) EmeraldSoft else AmberSoft,
                        containerColor = if (dns.dkimSelectorsFound.isNotEmpty()) EmeraldContainer else AmberContainer,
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
                if (dns.emailPostureSummary.isNotBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = dns.emailPostureSummary,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (dns.emailPostureSummary.contains("قوية")) EmeraldSoft else AmberSoft
                    )
                }
            }
            if (dns.dnssecNote.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Surface(
                    shape = RoundedCornerShape(8.dp),
                    color = AbyssSurface,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = dns.dnssecNote,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (dns.dnssecValidated == true) EmeraldSoft else TextSecondary,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                    )
                }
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
                                text = "لا توجد استجابة UDP/53 (طبيعي إن لم يكن الهدف خادم DNS).",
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

@Composable
fun PassiveOsHintCard(hint: com.example.domain.network.PassiveOsHint) {
    CyberCard(borderColor = HairlineBorder) {
        SectionHeader(
            title = "تلميح النظام / المنصة (تحليل سلبي)",
            icon = Icons.Outlined.Lan,
            subtitle = "تقدير محافظ بدرجة ثقة ${hint.confidence}% (بدون فحص خام)"
        )
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = hint.inferredFamily,
                style = MaterialTheme.typography.titleSmall,
                color = CyanPulse,
                modifier = Modifier.weight(1f)
            )
            StatusPill(
                label = "ثقة ${hint.confidence}%",
                color = if (hint.confidence >= 60) TealSecondary else AmberSoft,
                containerColor = if (hint.confidence >= 60) TealContainer else AmberContainer,
                showDot = false
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        hint.signals.forEach { sig ->
            Text("• $sig", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = hint.limitationNote,
            style = MaterialTheme.typography.labelSmall,
            color = TextSecondary
        )
    }
}

@Composable
fun StageLogCard(logs: List<String>) {
    CyberCard {
        Text("سجل مراحل الفحص:", style = MaterialTheme.typography.titleSmall, color = TextPrimary)
        Spacer(modifier = Modifier.height(6.dp))
        Surface(
            shape = RoundedCornerShape(8.dp),
            color = AbyssSurface,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                logs.forEach { line ->
                    Text("• $line", style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                }
            }
        }
    }
}
