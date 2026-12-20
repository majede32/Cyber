package com.example.domain.scanner

import com.example.data.local.EvidenceEntity
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DnsAnalysisResult
import com.example.domain.network.DnsAnalyzer
import com.example.domain.network.PortScanResult
import com.example.domain.network.TlsAnalysisResult
import com.example.domain.network.TlsAnalyzer
import com.example.domain.network.UdpMultiScanResult
import com.example.domain.network.UdpPortScanner
import com.example.domain.network.WebFingerprintResult
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class ScanProfile(
    val labelAr: String,
    val descriptionAr: String,
    val config: ScanStageConfig
) {
    FULL(
        labelAr = "فحص شامل",
        descriptionAr = "TCP + UDP + الويب + TLS + DNS",
        config = ScanStageConfig(runPorts = true, runUdp = true, runWeb = true, runTls = true, runDns = true)
    ),
    QUICK_AUDIT(
        labelAr = "تدقيق سريع",
        descriptionAr = "منافذ الويب + الرؤوس + TLS",
        config = ScanStageConfig(runPorts = true, runUdp = false, runWeb = true, runTls = true, runDns = false, customPorts = "80,443,8080,8443")
    ),
    WEB_SECURITY(
        labelAr = "تدقيق الويب",
        descriptionAr = "الويب + OPTIONS + TLS + DNS",
        config = ScanStageConfig(runPorts = false, runUdp = false, runWeb = true, runTls = true, runDns = true)
    ),
    NETWORK_PORTS(
        labelAr = "الشبكة والمنافذ",
        descriptionAr = "22 منفذ TCP + UDP (53/123/3478)",
        config = ScanStageConfig(runPorts = true, runUdp = true, runWeb = false, runTls = false, runDns = false)
    )
}

data class ScanStageConfig(
    val runPorts: Boolean = true,
    val runUdp: Boolean = true,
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

data class ScanComparisonSnapshot(
    val target: String,
    val openTcpCount: Int,
    val openUdpCount: Int,
    val missingHeadersCount: Int,
    val completedAt: Long
)

data class MultiStageScanState(
    val target: String = "",
    val isRunning: Boolean = false,
    val currentStageLabel: String = "",
    val portsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val udpStage: ScanStageStatus = ScanStageStatus.IDLE,
    val webStage: ScanStageStatus = ScanStageStatus.IDLE,
    val tlsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val dnsStage: ScanStageStatus = ScanStageStatus.IDLE,
    val portResult: PortScanResult? = null,
    val udpResult: UdpMultiScanResult? = null,
    val webResult: WebFingerprintResult? = null,
    val tlsResult: TlsAnalysisResult? = null,
    val dnsResult: DnsAnalysisResult? = null,
    val previousSnapshot: ScanComparisonSnapshot? = null,
    val completedAt: Long? = null,
    val errorMessage: String? = null
)

/**
 * Multi-stage defensive assessment controller orchestrating:
 * TCP Ports -> UDP Multi-Port (DNS/NTP/STUN) -> Web/Headers/OPTIONS/HEAD -> TLS/SSL -> DNS (DoH/UDP).
 * Runs natively in Kotlin inside ViewModel scope so scans continue seamlessly across tab switches.
 */
class SecurityScanController {

    private val _state = MutableStateFlow(MultiStageScanState())
    val state: StateFlow<MultiStageScanState> = _state.asStateFlow()

    suspend fun runFullScan(rawTarget: String, config: ScanStageConfig) {
        val cleaned = rawTarget.trim()
        val host = AuthorizedSecurityScanner.sanitizeHost(cleaned)
        if (host.isEmpty()) {
            _state.value = _state.value.copy(
                target = cleaned,
                isRunning = false,
                errorMessage = "أدخل نطاقاً أو عنوان IP صالحاً."
            )
            return
        }

        val prev = _state.value
        val previousSnapshot = if (prev.completedAt != null && prev.target.equals(host, ignoreCase = true)) {
            ScanComparisonSnapshot(
                target = prev.target,
                openTcpCount = prev.portResult?.openFindings?.size ?: 0,
                openUdpCount = prev.udpResult?.findings?.count { it.reachable } ?: 0,
                missingHeadersCount = prev.webResult?.securityHeaders?.count { !it.present } ?: 0,
                completedAt = prev.completedAt
            )
        } else {
            prev.previousSnapshot
        }

        _state.value = MultiStageScanState(
            target = host,
            isRunning = true,
            currentStageLabel = "تهيئة الفحص المتعدد المراحل...",
            portsStage = if (config.runPorts) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            udpStage = if (config.runUdp) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            webStage = if (config.runWeb) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            tlsStage = if (config.runTls) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            dnsStage = if (config.runDns) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            previousSnapshot = previousSnapshot
        )

        if (config.runPorts) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 1: فحص منافذ TCP وكشف الخدمات...",
                portsStage = ScanStageStatus.RUNNING
            )
            val ports = AuthorizedSecurityScanner.parsePortList(config.customPorts)
            val portRes = AuthorizedSecurityScanner.scanPorts(host, ports)
            _state.value = _state.value.copy(
                portsStage = ScanStageStatus.DONE,
                portResult = portRes
            )
        }

        if (config.runUdp) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 2: فحص UDP (DNS/53 · NTP/123 · STUN/3478)...",
                udpStage = ScanStageStatus.RUNNING
            )
            val udpRes = UdpPortScanner.scan(host)
            _state.value = _state.value.copy(
                udpStage = ScanStageStatus.DONE,
                udpResult = udpRes
            )
        }

        if (config.runWeb) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 3: فحص الويب وOPTIONS و20 مسار HEAD...",
                webStage = ScanStageStatus.RUNNING
            )
            val webRes = AuthorizedSecurityScanner.fingerprintWeb(cleaned)
            _state.value = _state.value.copy(
                webStage = ScanStageStatus.DONE,
                webResult = webRes
            )
        }

        if (config.runTls) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 4: تحليل شهادة وإعدادات TLS/SSL...",
                tlsStage = ScanStageStatus.RUNNING
            )
            val tlsRes = TlsAnalyzer.analyze(host)
            _state.value = _state.value.copy(
                tlsStage = ScanStageStatus.DONE,
                tlsResult = tlsRes
            )
        }

        if (config.runDns) {
            _state.value = _state.value.copy(
                currentStageLabel = "المرحلة 5: تحليل DNS وSPF وDMARC وDNSSEC...",
                dnsStage = ScanStageStatus.RUNNING
            )
            val dnsRes = DnsAnalyzer.analyze(host)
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
        s.udpResult?.takeIf { it.error == null }?.let { udp ->
            UdpPortScanner.udpResultToEvidence(host, udp).forEach { ev ->
                collected.add(ev.copy(assetId = assetId))
            }
        }
        s.webResult?.takeIf { it.error == null }?.let { web ->
            AuthorizedSecurityScanner.webResultToEvidence(host, web).forEach { ev ->
                collected.add(ev.copy(assetId = assetId))
            }
        }
        s.tlsResult?.takeIf { it.error == null }?.let { tls ->
            TlsAnalyzer.tlsResultToEvidence(host, tls).forEach { ev ->
                collected.add(ev.copy(assetId = assetId))
            }
        }
        s.dnsResult?.takeIf { it.dohAvailable || it.udpProbe?.reachable == true }?.let { dns ->
            DnsAnalyzer.dnsResultToEvidence(host, dns).forEach { ev ->
                collected.add(ev.copy(assetId = assetId))
            }
        }
        return collected
    }
}
