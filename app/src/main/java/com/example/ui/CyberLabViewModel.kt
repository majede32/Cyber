package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AssetEntity
import com.example.data.local.CyberLabDatabase
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.data.repository.CyberLabRepository
import com.example.domain.evidence.UnifiedAnalysisSummary
import com.example.domain.evidence.UnifiedEvidenceEngine
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DiscoveredHost
import com.example.domain.network.DnsLookupResult
import com.example.domain.network.LanDiscoveryResult
import com.example.domain.network.LocalHostDiscovery
import com.example.domain.network.NetworkDiagnosticsProvider
import com.example.domain.network.NetworkSnapshot
import com.example.domain.network.PortFinding
import com.example.domain.network.PortScanResult
import com.example.domain.network.WebFingerprintResult
import com.example.domain.report.ReportBuilder
import com.example.domain.risk.RiskPostureReport
import com.example.domain.risk.SecurityRiskEngine
import com.example.domain.scanner.MultiStageScanState
import com.example.domain.scanner.ScanStageConfig
import com.example.domain.scanner.SecurityScanController
import com.example.domain.scheduler.AuditScheduleConfig
import com.example.domain.scheduler.AuditScheduler
import com.example.domain.scheduler.ScheduledAuditRecord
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class CyberTab(val route: String) {
    DASHBOARD("dashboard"),
    SCANNER("scanner"),
    RISK("risk"),
    ASSETS("assets"),
    REPORTS("reports")
}

class CyberLabViewModel(application: Application) : AndroidViewModel(application) {

    private val database = CyberLabDatabase.getInstance(application)
    private val repository = CyberLabRepository(
        assetDao = database.assetDao(),
        evidenceDao = database.evidenceDao(),
        securityReportDao = database.securityReportDao()
    )
    private val scanController = SecurityScanController()
    private val networkProvider = NetworkDiagnosticsProvider(application)

    val scanState: StateFlow<MultiStageScanState> = scanController.state

    val assets: StateFlow<List<AssetEntity>> = repository.assets.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList()
    )

    val evidenceItems: StateFlow<List<EvidenceEntity>> = repository.evidenceItems.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList()
    )

    val reports: StateFlow<List<SecurityReportEntity>> = repository.reports.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList()
    )

    val unifiedSummary: StateFlow<UnifiedAnalysisSummary> = combine(assets, evidenceItems) { a, e ->
        UnifiedEvidenceEngine.correlate(a, e)
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        UnifiedAnalysisSummary(emptyList(), 0, 0, 0)
    )

    val riskReport: StateFlow<RiskPostureReport> = combine(
        scanState,
        evidenceItems,
        unifiedSummary
    ) { scan, evidence, summary ->
        SecurityRiskEngine.evaluate(
            portScan = scan.portResult,
            webResult = scan.webResult,
            tlsResult = scan.tlsResult,
            dnsResult = scan.dnsResult,
            udpResult = scan.udpResult,
            evidenceItems = evidence,
            correlationSummary = summary
        )
    }.stateIn(
        viewModelScope,
        SharingStarted.WhileSubscribed(5000),
        RiskPostureReport(100, "لا توجد نتائج بعد", emptyList(), 0, 0, 0, 0)
    )

    private val _selectedTab = MutableStateFlow(CyberTab.DASHBOARD)
    val selectedTab: StateFlow<CyberTab> = _selectedTab.asStateFlow()

    private val _networkSnapshot = MutableStateFlow(NetworkSnapshot())
    val networkSnapshot: StateFlow<NetworkSnapshot> = _networkSnapshot.asStateFlow()

    private val _dnsResult = MutableStateFlow<DnsLookupResult?>(null)
    val dnsResult: StateFlow<DnsLookupResult?> = _dnsResult.asStateFlow()

    private val _isDnsLoading = MutableStateFlow(false)
    val isDnsLoading: StateFlow<Boolean> = _isDnsLoading.asStateFlow()

    private val _portScanResult = MutableStateFlow<PortScanResult?>(null)
    val portScanResult: StateFlow<PortScanResult?> = _portScanResult.asStateFlow()

    private val _isPortScanning = MutableStateFlow(false)
    val isPortScanning: StateFlow<Boolean> = _isPortScanning.asStateFlow()

    private val _webFingerprintResult = MutableStateFlow<WebFingerprintResult?>(null)
    val webFingerprintResult: StateFlow<WebFingerprintResult?> = _webFingerprintResult.asStateFlow()

    private val _isWebFingerprinting = MutableStateFlow(false)
    val isWebFingerprinting: StateFlow<Boolean> = _isWebFingerprinting.asStateFlow()

    private val _toastMessage = MutableSharedFlow<String>()
    val toastMessage: SharedFlow<String> = _toastMessage.asSharedFlow()

    private val _lanDiscoveryResult = MutableStateFlow<LanDiscoveryResult?>(null)
    val lanDiscoveryResult: StateFlow<LanDiscoveryResult?> = _lanDiscoveryResult.asStateFlow()

    private val _isDiscoveringLan = MutableStateFlow(false)
    val isDiscoveringLan: StateFlow<Boolean> = _isDiscoveringLan.asStateFlow()

    private val _lanProgress = MutableStateFlow(0 to 0)
    val lanProgress: StateFlow<Pair<Int, Int>> = _lanProgress.asStateFlow()

    private val _scheduleConfig = MutableStateFlow(AuditScheduleConfig())
    val scheduleConfig: StateFlow<AuditScheduleConfig> = _scheduleConfig.asStateFlow()

    private val _auditHistory = MutableStateFlow<List<ScheduledAuditRecord>>(emptyList())
    val auditHistory: StateFlow<List<ScheduledAuditRecord>> = _auditHistory.asStateFlow()

    init {
        refreshNetworkSnapshot()
        _scheduleConfig.value = AuditScheduler.loadConfig(application)
        _auditHistory.value = AuditScheduler.loadHistory(application)
    }

    fun selectTab(tab: CyberTab) {
        _selectedTab.value = tab
    }

    private var activeScanJob: kotlinx.coroutines.Job? = null

    // --- Multi-Stage Security Scan Controller ---
    fun runMultiStageScan(target: String, config: ScanStageConfig) {
        activeScanJob?.cancel()
        activeScanJob = viewModelScope.launch {
            try {
                scanController.runFullScan(target, config)
                val s = scanController.state.value
                if (s.errorMessage != null) {
                    _toastMessage.emit(s.errorMessage)
                } else {
                    _toastMessage.emit("اكتمل الفحص الأمني — افتح تبويب المخاطر لمراجعة التقييم.")
                }
            } catch (_: kotlinx.coroutines.CancellationException) {
                scanController.markCancelled()
                _toastMessage.emit("تم إيقاف الفحص.")
            }
        }
    }

    fun cancelMultiStageScan() {
        activeScanJob?.cancel()
        activeScanJob = null
        scanController.markCancelled()
    }

    fun ingestAllScanEvidence(assetId: Long? = null) {
        val items = scanController.collectAllEvidence(assetId)
        if (items.isEmpty()) {
            viewModelScope.launch { _toastMessage.emit("لا توجد نتائج فحص لحفظها كأدلة.") }
            return
        }
        viewModelScope.launch {
            items.forEach { repository.saveEvidence(it) }
            _toastMessage.emit("تم حفظ ${items.size} دليل تقني وتحديث ربط الأدلة.")
        }
    }

    // --- Defensive LAN Host Discovery (RFC1918 only) ---
    private var activeLanJob: kotlinx.coroutines.Job? = null

    fun startLanDiscovery(prefixOrIp: String) {
        activeLanJob?.cancel()
        _isDiscoveringLan.value = true
        _lanProgress.value = 0 to 254
        activeLanJob = viewModelScope.launch {
            try {
                val res = LocalHostDiscovery.discover(
                    rawPrefixOrIp = prefixOrIp,
                    onProgress = { done, total -> _lanProgress.value = done to total }
                )
                _lanDiscoveryResult.value = res
                _toastMessage.emit(
                    res.error ?: "اكتشف ${res.hosts.size} جهاز نشط في ${res.subnetPrefix}."
                )
            } catch (_: kotlinx.coroutines.CancellationException) {
                _toastMessage.emit("تم إيقاف اكتشاف الشبكة.")
            } finally {
                _isDiscoveringLan.value = false
            }
        }
    }

    fun cancelLanDiscovery() {
        activeLanJob?.cancel()
        activeLanJob = null
        _isDiscoveringLan.value = false
    }

    fun saveDiscoveredHostAsAsset(host: DiscoveredHost) {
        viewModelScope.launch {
            repository.saveAsset(
                AssetEntity(
                    name = host.hostname.ifBlank { host.ip },
                    targetIdentifier = host.ip,
                    assetType = "HOST",
                    vendor = "",
                    product = "",
                    version = "",
                    cpeString = "",
                    notes = buildString {
                        append(host.deviceHint)
                        if (host.openPorts.isNotEmpty()) append(" | Ports: ${host.openPorts.joinToString(",")}")
                    }
                )
            )
            _toastMessage.emit("تمت إضافة ${host.ip} إلى جرد الأصول.")
        }
    }

    // --- Scheduled Background Audits (WorkManager) ---
    fun schedulePeriodicAudit(target: String, intervalHours: Long, unmeteredOnly: Boolean = true) {
        val clean = AuthorizedSecurityScanner.sanitizeHost(target)
        if (!AuthorizedSecurityScanner.isValidHostOrIp(clean)) {
            viewModelScope.launch { _toastMessage.emit("أدخل هدفاً صالحاً لجدولة التدقيق.") }
            return
        }
        val cfg = AuditScheduler.schedule(getApplication(), clean, intervalHours, unmeteredOnly)
        _scheduleConfig.value = cfg
        viewModelScope.launch {
            _toastMessage.emit("تم تفعيل الجدولة الدورية لـ ${cfg.target}.")
        }
    }

    fun cancelPeriodicAudit() {
        _scheduleConfig.value = AuditScheduler.cancel(getApplication())
        viewModelScope.launch { _toastMessage.emit("تم إلغاء الجدولة الدورية.") }
    }

    fun clearAuditHistory() {
        AuditScheduler.clearHistory(getApplication())
        _auditHistory.value = emptyList()
    }

    // --- Assets CRUD ---
    fun addAsset(
        name: String,
        targetIdentifier: String,
        assetType: String,
        vendor: String,
        product: String,
        version: String,
        cpeString: String,
        notes: String
    ) {
        if (name.isBlank()) return
        viewModelScope.launch {
            repository.saveAsset(
                AssetEntity(
                    name = name.trim(),
                    targetIdentifier = targetIdentifier.trim().ifBlank { name.trim() },
                    assetType = assetType,
                    vendor = vendor.trim(),
                    product = product.trim(),
                    version = version.trim(),
                    cpeString = cpeString.trim(),
                    notes = notes.trim()
                )
            )
            _toastMessage.emit("تم حفظ الأصل في المختبر المحلي.")
        }
    }

    fun deleteAsset(id: Long) {
        viewModelScope.launch {
            repository.deleteAsset(id)
            _toastMessage.emit("تم حذف الأصل.")
        }
    }

    // --- Evidence CRUD ---
    fun addEvidence(
        asset: AssetEntity?,
        category: String,
        indicatorKey: String,
        observedValue: String,
        notes: String
    ) {
        if (observedValue.isBlank()) return
        val extracted = UnifiedEvidenceEngine.extractIdentity(observedValue)
        viewModelScope.launch {
            repository.saveEvidence(
                EvidenceEntity(
                    assetId = asset?.id,
                    assetLabel = asset?.name.orEmpty(),
                    category = category,
                    sourceEngine = if (extracted != null) "IDENTITY_ENGINE" else "MANUAL",
                    indicatorKey = indicatorKey.trim().ifBlank { category },
                    observedValue = observedValue.trim(),
                    extractedVendor = extracted?.vendor.orEmpty(),
                    extractedProduct = extracted?.product.orEmpty(),
                    extractedVersion = extracted?.version.orEmpty(),
                    confidence = extracted?.confidence ?: 50,
                    notes = notes.trim()
                )
            )
            _toastMessage.emit(
                if (extracted != null && extracted.product.isNotBlank()) {
                    "تم حفظ الدليل واستخراج الهوية: ${extracted.product} ${extracted.version}".trim()
                } else {
                    "تم حفظ الدليل التقني محلياً."
                }
            )
        }
    }

    fun deleteEvidence(id: Long) {
        viewModelScope.launch {
            repository.deleteEvidence(id)
        }
    }

    // --- Quick Network Tools inside Assets tab ---
    fun refreshNetworkSnapshot() {
        _networkSnapshot.value = networkProvider.captureSnapshot()
    }

    fun runDnsLookup(host: String) {
        if (host.isBlank()) return
        _isDnsLoading.value = true
        viewModelScope.launch {
            _dnsResult.value = networkProvider.lookupDns(host)
            _isDnsLoading.value = false
        }
    }

    fun runPortScan(host: String, portsInput: String) {
        if (host.isBlank()) return
        _isPortScanning.value = true
        viewModelScope.launch {
            val ports = AuthorizedSecurityScanner.parsePortList(portsInput)
            val result = AuthorizedSecurityScanner.scanPorts(host, ports)
            _portScanResult.value = result
            _isPortScanning.value = false
            if (result.error == null) {
                _toastMessage.emit("اكتمل فحص ${result.scannedCount} منفذ: ${result.openFindings.size} مفتوح.")
            }
        }
    }

    fun savePortFindingAsEvidence(host: String, finding: PortFinding) {
        viewModelScope.launch {
            repository.saveEvidence(AuthorizedSecurityScanner.portFindingToEvidence(host, finding))
            _toastMessage.emit("تم حفظ نتيجة المنفذ TCP/${finding.port} كدليل تقني.")
        }
    }

    fun runWebFingerprint(urlOrHost: String) {
        if (urlOrHost.isBlank()) return
        _isWebFingerprinting.value = true
        viewModelScope.launch {
            val result = AuthorizedSecurityScanner.fingerprintWeb(urlOrHost)
            _webFingerprintResult.value = result
            _isWebFingerprinting.value = false
            if (result.error == null) {
                _toastMessage.emit("تم تحليل بصمة الويب (HTTP ${result.statusCode}).")
            }
        }
    }

    fun saveWebFingerprintAsEvidence(result: WebFingerprintResult) {
        val host = AuthorizedSecurityScanner.sanitizeHost(result.finalUrl.ifBlank { result.targetUrl })
        val items = AuthorizedSecurityScanner.webResultToEvidence(host, result)
        if (items.isEmpty()) return
        viewModelScope.launch {
            items.forEach { repository.saveEvidence(it) }
            _toastMessage.emit("تم حفظ ${items.size} أدلة من بصمة الويب.")
        }
    }

    // --- Reports ---
    fun generateReport(title: String, scopeSummary: String) {
        viewModelScope.launch {
            val report = ReportBuilder.buildReport(
                title = title,
                scopeSummary = scopeSummary,
                assets = assets.value,
                evidence = evidenceItems.value,
                scanState = scanState.value,
                riskReport = riskReport.value
            )
            repository.saveReport(report)
            _toastMessage.emit("تم إنشاء التقرير وحفظه محلياً.")
        }
    }

    fun exportReportHtml(uri: Uri, report: SecurityReportEntity) {
        viewModelScope.launch {
            val html = ReportBuilder.toHtml(report)
            ReportBuilder.writeTextToUri(getApplication(), uri, html).fold(
                onSuccess = { _toastMessage.emit("تم تصدير تقرير HTML بنجاح.") },
                onFailure = { _toastMessage.emit(it.message ?: "تعذر تصدير HTML.") }
            )
        }
    }

    fun exportReportJson(uri: Uri, report: SecurityReportEntity) {
        viewModelScope.launch {
            val json = ReportBuilder.toJson(report)
            ReportBuilder.writeTextToUri(getApplication(), uri, json).fold(
                onSuccess = { _toastMessage.emit("تم تصدير تقرير JSON بنجاح.") },
                onFailure = { _toastMessage.emit(it.message ?: "تعذر تصدير JSON.") }
            )
        }
    }

    fun exportReportPdf(uri: Uri, report: SecurityReportEntity) {
        viewModelScope.launch {
            ReportBuilder.writePdfToUri(getApplication(), uri, report).fold(
                onSuccess = { _toastMessage.emit("تم تصدير تقرير PDF بنجاح.") },
                onFailure = { _toastMessage.emit(it.message ?: "تعذر تصدير PDF.") }
            )
        }
    }

    fun deleteReport(id: Long) {
        viewModelScope.launch {
            repository.deleteReport(id)
            _toastMessage.emit("تم حذف التقرير.")
        }
    }
}
