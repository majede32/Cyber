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
import kotlinx.coroutines.CancellationException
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
        descriptionAr = "22 منفذ TCP + UDP",
        config = ScanStageConfig(runPorts = true, runUdp = true, runWeb = false, runTls = false, runDns = false)
    )
}

data class ScanStageConfig(
    val runPorts: Boolean = true,
    val runUdp: Boolean = true,
    val runWeb: Boolean = true,
    val runTls: Boolean = true,
    val runDns: Boolean = true,
    val customPorts: String = "",
    val customUdpPorts: String = "",
    val timeoutMs: Int = 700,
    val maxConcurrency: Int = 6,
    val useExternalDoh: Boolean = false
)

enum class ScanStageStatus {
    IDLE,
    RUNNING,
    DONE,
    SKIPPED,
    CANCELLED
}

data class ScanComparisonSnapshot(
    val target: String,
    val openTcpCount: Int,
    val openUdpCount: Int,
    val missingHeadersCount: Int,
    val completedAt: Long,
    val openTcpPorts: Set<Int> = emptySet(),
    val openUdpPorts: Set<Int> = emptySet(),
    val missingHeaders: Set<String> = emptySet(),
    val detectedTechNames: Set<String> = emptySet()
)

data class ScanDiffResult(
    val target: String,
    val tcpDelta: Int,
    val udpDelta: Int,
    val missingHeadersDelta: Int,
    val addedTcpPorts: List<Int>,
    val removedTcpPorts: List<Int>,
    val addedUdpPorts: List<Int>,
    val removedUdpPorts: List<Int>,
    val newlyMissingHeaders: List<String>,
    val newlyFixedHeaders: List<String>
)

fun computeScanDiff(prev: ScanComparisonSnapshot, cur: MultiStageScanState): ScanDiffResult {
    val curTcp = cur.portResult?.openFindings?.map { it.port }?.toSet().orEmpty()
    val curUdp = cur.udpResult?.findings?.filter { it.reachable }?.map { it.port }?.toSet().orEmpty()
    val curMissing = cur.webResult?.securityHeaders?.filter { !it.present }?.map { it.name }?.toSet().orEmpty()
    return ScanDiffResult(
        target = prev.target,
        tcpDelta = curTcp.size - prev.openTcpCount,
        udpDelta = curUdp.size - prev.openUdpCount,
        missingHeadersDelta = curMissing.size - prev.missingHeadersCount,
        addedTcpPorts = (curTcp - prev.openTcpPorts).sorted(),
        removedTcpPorts = (prev.openTcpPorts - curTcp).sorted(),
        addedUdpPorts = (curUdp - prev.openUdpPorts).sorted(),
        removedUdpPorts = (prev.openUdpPorts - curUdp).sorted(),
        newlyMissingHeaders = (curMissing - prev.missingHeaders).sorted(),
        newlyFixedHeaders = (prev.missingHeaders - curMissing).sorted()
    )
}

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
    val stageLogs: List<String> = emptyList(),
    val completedAt: Long? = null,
    val errorMessage: String? = null
)

/**
 * Multi-stage defensive assessment controller supporting:
 * - Customizable TCP & UDP port lists, timeout, concurrency, and optional external DoH.
 * - Clean coroutine cancellation (Stop Scan) with per-stage logs.
 */
class SecurityScanController {

    private val _state = MutableStateFlow(MultiStageScanState())
    val state: StateFlow<MultiStageScanState> = _state.asStateFlow()

    private fun appendLog(line: String) {
        _state.value = _state.value.copy(stageLogs = (_state.value.stageLogs + line).takeLast(24))
    }

    fun markCancelled() {
        val cur = _state.value
        if (!cur.isRunning) return
        _state.value = cur.copy(
            isRunning = false,
            currentStageLabel = "تم إيقاف الفحص من قِبل المستخدم.",
            portsStage = if (cur.portsStage == ScanStageStatus.RUNNING) ScanStageStatus.CANCELLED else cur.portsStage,
            udpStage = if (cur.udpStage == ScanStageStatus.RUNNING) ScanStageStatus.CANCELLED else cur.udpStage,
            webStage = if (cur.webStage == ScanStageStatus.RUNNING) ScanStageStatus.CANCELLED else cur.webStage,
            tlsStage = if (cur.tlsStage == ScanStageStatus.RUNNING) ScanStageStatus.CANCELLED else cur.tlsStage,
            dnsStage = if (cur.dnsStage == ScanStageStatus.RUNNING) ScanStageStatus.CANCELLED else cur.dnsStage,
            stageLogs = (cur.stageLogs + "تم إيقاف الفحص يدوياً.").takeLast(24),
            completedAt = System.currentTimeMillis()
        )
    }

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
            val prevTcp = prev.portResult?.openFindings?.map { it.port }?.toSet().orEmpty()
            val prevUdp = prev.udpResult?.findings?.filter { it.reachable }?.map { it.port }?.toSet().orEmpty()
            val prevMissing = prev.webResult?.securityHeaders?.filter { !it.present }?.map { it.name }?.toSet().orEmpty()
            val prevTech = prev.webResult?.detectedTech?.map { it.name }?.toSet().orEmpty()
            ScanComparisonSnapshot(
                target = prev.target,
                openTcpCount = prevTcp.size,
                openUdpCount = prevUdp.size,
                missingHeadersCount = prevMissing.size,
                completedAt = prev.completedAt,
                openTcpPorts = prevTcp,
                openUdpPorts = prevUdp,
                missingHeaders = prevMissing,
                detectedTechNames = prevTech
            )
        } else {
            prev.previousSnapshot
        }

        val boundedTimeout = config.timeoutMs.coerceIn(350, 4000)
        val boundedConcurrency = config.maxConcurrency.coerceIn(1, 12)

        _state.value = MultiStageScanState(
            target = host,
            isRunning = true,
            currentStageLabel = "تهيئة الفحص المتعدد المراحل...",
            portsStage = if (config.runPorts) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            udpStage = if (config.runUdp) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            webStage = if (config.runWeb) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            tlsStage = if (config.runTls) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            dnsStage = if (config.runDns) ScanStageStatus.IDLE else ScanStageStatus.SKIPPED,
            previousSnapshot = previousSnapshot,
            stageLogs = listOf("بدء الفحص على $host (timeout=${boundedTimeout}ms, conc=$boundedConcurrency, DoH=${if (config.useExternalDoh) "ON" else "OFF"})")
        )

        try {
            if (config.runPorts) {
                _state.value = _state.value.copy(
                    currentStageLabel = "المرحلة 1: فحص منافذ TCP وكشف الخدمات...",
                    portsStage = ScanStageStatus.RUNNING
                )
                val ports = AuthorizedSecurityScanner.parsePortList(config.customPorts)
                val portRes = AuthorizedSecurityScanner.scanPorts(host, ports, boundedTimeout, boundedConcurrency)
                _state.value = _state.value.copy(portsStage = ScanStageStatus.DONE, portResult = portRes)
                appendLog(
                    if (portRes.error != null) "TCP خطأ: ${portRes.error}"
                    else "TCP مكتمل: ${portRes.openFindings.size}/${portRes.scannedCount} مفتوح (${portRes.durationMs}ms)"
                )
            }

            if (config.runUdp) {
                _state.value = _state.value.copy(
                    currentStageLabel = "المرحلة 2: فحص منافذ UDP وتصنيف الحالة...",
                    udpStage = ScanStageStatus.RUNNING
                )
                val udpPorts = UdpPortScanner.parseUdpPortList(config.customUdpPorts)
                val udpRes = UdpPortScanner.scan(host, udpPorts, maxOf(boundedTimeout, 1500), boundedConcurrency.coerceAtMost(6))
                _state.value = _state.value.copy(udpStage = ScanStageStatus.DONE, udpResult = udpRes)
                appendLog(
                    if (udpRes.error != null) "UDP خطأ: ${udpRes.error}"
                    else "UDP مكتمل: ${udpRes.findings.count { it.reachable }}/${udpRes.findings.size} يستجيب (${udpRes.durationMs}ms)"
                )
            }

            if (config.runWeb) {
                _state.value = _state.value.copy(
                    currentStageLabel = "المرحلة 3: فحص الويب وOPTIONS و20 مسار HEAD...",
                    webStage = ScanStageStatus.RUNNING
                )
                val webRes = AuthorizedSecurityScanner.fingerprintWeb(cleaned, maxOf(boundedTimeout * 4, 3500))
                _state.value = _state.value.copy(webStage = ScanStageStatus.DONE, webResult = webRes)
                appendLog(
                    if (webRes.error != null) "Web خطأ: ${webRes.error}"
                    else "Web مكتمل: HTTP ${webRes.statusCode} · ${webRes.detectedTech.size} تقنية (${webRes.latencyMs}ms)"
                )
            }

            if (config.runTls) {
                _state.value = _state.value.copy(
                    currentStageLabel = "المرحلة 4: تحليل شهادة وإعدادات TLS/SSL...",
                    tlsStage = ScanStageStatus.RUNNING
                )
                val tlsRes = TlsAnalyzer.analyze(host, timeoutMs = maxOf(boundedTimeout * 4, 3500))
                _state.value = _state.value.copy(tlsStage = ScanStageStatus.DONE, tlsResult = tlsRes)
                appendLog(
                    if (tlsRes.error != null) "TLS خطأ: ${tlsRes.error}"
                    else "TLS مكتمل: ${tlsRes.protocol} (${tlsRes.daysRemaining}d left)"
                )
            }

            if (config.runDns) {
                _state.value = _state.value.copy(
                    currentStageLabel = "المرحلة 5: تحليل DNS (${if (config.useExternalDoh) "محلي + DoH" else "محلي فقط"})...",
                    dnsStage = ScanStageStatus.RUNNING
                )
                val dnsRes = DnsAnalyzer.analyze(host, timeoutMs = maxOf(boundedTimeout * 4, 3000), useExternalDoh = config.useExternalDoh)
                _state.value = _state.value.copy(dnsStage = ScanStageStatus.DONE, dnsResult = dnsRes)
                appendLog(
                    if (dnsRes.error != null) "DNS خطأ: ${dnsRes.error}"
                    else "DNS مكتمل: ${dnsRes.aRecords.size} A (DoH=${dnsRes.dohAvailable})"
                )
            }

            _state.value = _state.value.copy(
                isRunning = false,
                currentStageLabel = "اكتملت جميع المراحل المحددة.",
                completedAt = System.currentTimeMillis()
            )
        } catch (ce: CancellationException) {
            markCancelled()
            throw ce
        }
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
