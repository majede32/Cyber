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
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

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
    onSavePortFinding: (host: String, finding: PortFinding) -> Unit
) {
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

@Composable
fun WebResultCard(web: WebFingerprintResult) {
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
                    LtrTechText("Final: ${ra.finalUrl}", color = TextSecondary)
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
                Text("التقنيات المرصودة (${web.detectedTech.size}):", style = MaterialTheme.typography.labelMedium, color = TextPrimary)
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
                val accessibleCount = web.wellKnownChecks.count { it.accessible }
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "استكشاف المسارات القياسية (HTTP HEAD — $accessibleCount/${web.wellKnownChecks.size} متاح):",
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
