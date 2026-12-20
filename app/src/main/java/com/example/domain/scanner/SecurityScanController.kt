package com.example.domain.scanner

import com.example.data.local.EvidenceEntity
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DnsAnalysisResult
import com.example.domain.network.DnsAnalyzer
import com.example.domain.network.PortScanResult
import com.example.domain.network.TlsAnalysisResult
import com.example.domain.network.TlsAnalyzer
import com.example.domain.network.WebFingerprintResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class ScanStageConfig(
    val runPorts: Boolean = true,
    val runWeb: Boolean = true,
    val runTls: Boolean = true,
    val runDns: Boolean = true,
    val customPorts: String = ""
)

enum class ScanStageStatus {
    IDLE,
    RUNNING,
    DONE,
    SKIPPED
}

data class MultiStageScanState(
    val target: String = "",
    val isRunning: Boolean = false,
    val currentStageLabel: String = "",
    val portsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val webStage: ScanStageStatus = ScanStageStatus.IDLE,
    val tlsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val dnsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val portResult: PortScanResult? = null,
    val webResult: WebFingerprintResult? = null,
    val tlsResult: TlsAnalysisResult? = null,
    val dnsResult: DnsAnalysisResult? = null,
    val completedAt: Long? = null,
    val errorMessage: String? = null
)

/**
 * Multi-stage defensive assessment controller orchestrating:
 * Network/TCP Ports -> Service Detection -> Web/Headers/Metadata -> TLS/SSL -> DNS (SPF/DMARC/DNSSEC).
 * Completely NVD-free and native Kotlin (no external Termux/Linux binaries).
 */
class SecurityScanController {

    private val _state = MutableStateFlow(MultiStageScanState())
    val state: StateFlow<MultiStageScanState> = _state.asStateFlow()

    suspend fun runFullScan(rawTarget: String, config: ScanStageConfig) {
        val cleaned = rawTarget.trim()
        val host = AuthorizedSecurityScanner.sanitizeHost(cleaned)
        if (host.isEmpty()) {
            _state.value = MultiStageScanState(
                target = cleaned,
                errorMessage = "أدخل نطاقاً أو عنوان IP صالحاً."
            )
            return
        }

        _state.value = MultiStageScanState(
            target = host,
            isRunning = true,
            currentStageLabel = "تهيئة الفحص المتعدد المراحل...",
            portsStage = if (config.runPorts) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            webStage = if (config.runWeb) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            tlsStage = if (config.runTls) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            dnsStage = if (config.runDns) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED
        )

        var portRes: PortScanResult? = null
        var webRes: WebFingerprintResult? = null
        var tlsRes: TlsAnalysisResult? = null
        var dnsRes: DnsAnalysisResult? = null

        if (config.runPorts) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 1: فحص منافذ TCP وكشف الخدمات...",
                portsStage = ScanStageStatus.RUNNING
            )
            val ports = AuthorizedSecurityScanner.parsePortList(config.customPorts)
            portRes = AuthorizedSecurityScanner.scanPorts(host, ports)
            _state.value = _state.value.copy(
                portsStage = ScanStageStatus.DONE,
                portResult = portRes
            )
        }

        if (config.runWeb) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 2: بصمة الويب ورؤوس الأمان والملفات القياسية...",
                webStage = ScanStageStatus.RUNNING
            )
            webRes = AuthorizedSecurityScanner.fingerprintWeb(cleaned)
            _state.value = _state.value.copy(
                webStage = ScanStageStatus.DONE,
                webResult = webRes
            )
        }

        if (config.runTls) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 3: تحليل شهادة وإعدادات TLS/SSL...",
                tlsStage = ScanStageStatus.RUNNING
            )
            tlsRes = TlsAnalyzer.analyze(host)
            _state.value = _state.value.copy(
                tlsStage = ScanStageStatus.DONE,
                tlsResult = tlsRes
            )
        }

        if (config.runDns) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 4: تحليل سجلات DNS وSPF وDMARC وDNSSEC...",
                dnsStage = ScanStageStatus.RUNNING
            )
            dnsRes = DnsAnalyzer.analyze(host)
            _state.value = _state.value.copy(
                dnsStage = ScanStageStatus.DONE,
                dnsResult = dnsRes
            )
        }

        _state.value = _state.value.copy(
            isRunning = false,
            currentStageLabel = "اكتملت جميع المراحل المحددة.",
            completedAt = System.currentTimeMillis()
        )
    }

    fun collectAllEvidence(assetId: Long? = null): List<EvidenceEntity> {
        val s = _state.value
        val host = s.target
        if (host.isBlank()) return emptyList()

        val collected = mutableListOf<EvidenceEntity>()
        s.portResult?.openFindings?.forEach { pf ->
            collected.add(AuthorizedSecurityScanner.portFindingToEvidence(host, pf).copy(assetId = assetId))
        }
        s.webResult?.takeIf { it.error == null }?.let { web ->
            AuthorizedSecurityScanner.webResultToEvidence(host, web).forEach { ev ->
                collected.add(ev.copy(assetId = assetId))
            }
        }
        s.tlsResult?.takeIf { it.error == null }?.let { tls ->
            collected.add(
                EvidenceEntity(
                    assetId = assetId,
                    assetLabel = host,
                    category = "CERTIFICATE",
                    sourceEngine = "NATIVE_TLS_ANALYZER",
                    indicatorKey = "TLS/${tls.protocol}",
                    observedValue = "${tls.protocol} | ${tls.cipherSuite} | Until ${tls.validUntil} | ${if (tls.isExpired) "EXPIRED" else "VALID"}",
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 92,
                    notes = tls.warnings.joinToString(" · ")
                )
            )
        }
        s.dnsResult?.takeIf { it.error == null && it.dohAvailable }?.let { dns ->
            val summary = "SPF=${if (dns.spfRecord.isNotBlank()) "YES" else "NO"} | DMARC=${if (dns.dmarcRecord.isNotBlank()) "YES" else "NO"} | DNSSEC=${dns.dnssecValidated}"
            collected.add(
                EvidenceEntity(
                    assetId = assetId,
                    assetLabel = host,
                    category = "CONFIG",
                    sourceEngine = "NATIVE_DNS_ANALYZER",
                    indicatorKey = "DNS Posture",
                    observedValue = summary,
                    extractedVendor = "",
                    extractedProduct = "",
                    extractedVersion = "",
                    confidence = 88,
                    notes = dns.warnings.joinToString(" · ")
                )
            )
        }
        return collected
    }
}
