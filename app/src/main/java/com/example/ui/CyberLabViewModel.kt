package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.local.AssetEntity
import com.example.data.local.CveEvaluationEntity
import com.example.data.local.CyberLabDatabase
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportEntity
import com.example.data.repository.CyberLabRepository
import com.example.domain.cve.AffectedRangeRule
import com.example.domain.cve.CpeParser
import com.example.domain.cve.CveEngineV2
import com.example.domain.cve.CveEvaluationResult
import com.example.domain.cve.TargetIdentity
import com.example.domain.evidence.UnifiedAnalysisSummary
import com.example.domain.evidence.UnifiedEvidenceEngine
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DnsLookupResult
import com.example.domain.network.NetworkDiagnosticsProvider
import com.example.domain.network.NetworkSnapshot
import com.example.domain.network.PortFinding
import com.example.domain.network.PortScanResult
import com.example.domain.network.WebFingerprintResult
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import com.example.domain.nvd.NvdDatabaseManager
import com.example.domain.nvd.NvdSearchHit
import com.example.domain.report.ReportBuilder
import com.example.domain.report.ReportDiffSummary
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
    NVD("nvd"),
    CVE("cve"),
    ASSETS("assets"),
    REPORTS("reports")
}

data class NvdSearchUiState(
    val query: String = "",
    val isSearching: Boolean = false,
    val hits: List<NvdSearchHit> = emptyList(),
    val errorMessage: String? = null,
    val hasSearched: Boolean = false
)

data class CveLabUiState(
    val isEvaluating: Boolean = false,
    val latestResult: CveEvaluationResult? = null,
    val batchResults: List<CveEvaluationResult> = emptyList(),
    val lastError: String? = null
)

class CyberLabViewModel(application: Application) : AndroidViewModel(application) {

    private val database = CyberLabDatabase.getInstance(application)
    private val repository = CyberLabRepository(
        assetDao = database.assetDao(),
        evidenceDao = database.evidenceDao(),
        cveEvaluationDao = database.cveEvaluationDao(),
        securityReportDao = database.securityReportDao()
    )
    private val nvdManager = NvdDatabaseManager(application)
    private val networkProvider = NetworkDiagnosticsProvider(application)

    val nvdState: StateFlow<NvdConnectionState> = nvdManager.state

    val assets: StateFlow<List<AssetEntity>> = repository.assets.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList()
    )

    val evidenceItems: StateFlow<List<EvidenceEntity>> = repository.evidenceItems.stateIn(
        viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList()
    )

    val evaluations: StateFlow<List<CveEvaluationEntity>> = repository.evaluations.stateIn(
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

    private val _selectedTab = MutableStateFlow(CyberTab.DASHBOARD)
    val selectedTab: StateFlow<CyberTab> = _selectedTab.asStateFlow()

    private val _nvdSearchState = MutableStateFlow(NvdSearchUiState())
    val nvdSearchState: StateFlow<NvdSearchUiState> = _nvdSearchState.asStateFlow()

    private val _cveLabState = MutableStateFlow(CveLabUiState())
    val cveLabState: StateFlow<CveLabUiState> = _cveLabState.asStateFlow()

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

    init {
        refreshNetworkSnapshot()
        viewModelScope.launch {
            nvdManager.restorePersistedConnection()
        }
    }

    fun selectTab(tab: CyberTab) {
        _selectedTab.value = tab
    }

    // --- SAF NVD Operations ---
    fun connectNvdDatabase(uri: Uri) {
        viewModelScope.launch {
            nvdManager.connectToUri(uri, takePermission = true)
            val status = nvdManager.state.value.status
            if (status == NvdConnectionStatus.READY) {
                _toastMessage.emit("تم ربط قاعدة NVD بنجاح (قراءة فقط دون نسخ).")
            } else if (status == NvdConnectionStatus.SCHEMA_PARTIAL) {
                _toastMessage.emit("تم فتح قاعدة SQLite مع نقص في بعض الجداول الأساسية.")
            } else {
                _toastMessage.emit(nvdManager.state.value.errorMessage ?: "تعذر ربط القاعدة.")
            }
        }
    }

    fun recheckNvdDatabase() {
        viewModelScope.launch {
            nvdManager.recheck()
            _toastMessage.emit("تم تحديث فحص اتصال قاعدة NVD.")
        }
    }

    fun disconnectNvdDatabase() {
        viewModelScope.launch {
            nvdManager.disconnect()
            _nvdSearchState.value = NvdSearchUiState()
            _toastMessage.emit("تم فك ارتباط قاعدة NVD.")
        }
    }

    fun searchNvd(query: String) {
        val trimmed = query.trim()
        _nvdSearchState.value = _nvdSearchState.value.copy(
            query = query,
            isSearching = trimmed.isNotEmpty(),
            errorMessage = null
        )
        if (trimmed.isEmpty()) {
            _nvdSearchState.value = NvdSearchUiState(query = "")
            return
        }
        viewModelScope.launch {
            val result = nvdManager.searchVulnerabilities(trimmed)
            result.fold(
                onSuccess = { hits ->
                    _nvdSearchState.value = NvdSearchUiState(
                        query = query,
                        isSearching = false,
                        hits = hits,
                        errorMessage = null,
                        hasSearched = true
                    )
                },
                onFailure = { ex ->
                    _nvdSearchState.value = NvdSearchUiState(
                        query = query,
                        isSearching = false,
                        hits = emptyList(),
                        errorMessage = ex.message ?: "تعذر تنفيذ البحث في قاعدة NVD.",
                        hasSearched = true
                    )
                }
            )
        }
    }

    // --- CVE Engine V2 Operations ---
    fun evaluateManualRule(
        asset: AssetEntity?,
        targetVendor: String,
        targetProduct: String,
        targetVersion: String,
        targetCpe: String,
        ruleCveId: String,
        ruleVendor: String,
        ruleProduct: String,
        exactVersion: String,
        startInc: String,
        startExc: String,
        endInc: String,
        endExc: String,
        severity: String,
        saveToHistory: Boolean = true
    ) {
        val target = TargetIdentity(
            vendor = targetVendor,
            product = targetProduct,
            version = targetVersion,
            rawCpe = targetCpe
        )
        val rule = AffectedRangeRule(
            cveId = ruleCveId.trim().uppercase().ifBlank { "LOCAL-CHECK" },
            vendor = ruleVendor,
            product = ruleProduct,
            exactVersion = exactVersion.trim().ifBlank { null },
            versionStartIncluding = startInc.trim().ifBlank { null },
            versionStartExcluding = startExc.trim().ifBlank { null },
            versionEndIncluding = endInc.trim().ifBlank { null },
            versionEndExcluding = endExc.trim().ifBlank { null },
            severity = severity
        )
        val result = CveEngineV2.evaluate(target, rule)
        _cveLabState.value = CveLabUiState(
            isEvaluating = false,
            latestResult = result,
            batchResults = emptyList(),
            lastError = null
        )

        if (saveToHistory) {
            viewModelScope.launch {
                repository.saveEvaluation(result.toEntity(asset, source = "MANUAL_RULE"))
                _toastMessage.emit("تم التقييم: ${result.verdict.labelAr}")
            }
        }
    }

    fun evaluateAgainstNvdDatabase(
        asset: AssetEntity?,
        targetVendor: String,
        targetProduct: String,
        targetVersion: String,
        targetCpe: String
    ) {
        val parsed = if (targetCpe.isNotBlank()) CpeParser.parse(targetCpe) else null
        val vendor = CpeParser.normalizeToken(targetVendor.ifBlank { parsed?.vendor.orEmpty() })
        val product = CpeParser.normalizeToken(targetProduct.ifBlank { parsed?.product.orEmpty() })
        val version = CpeParser.normalizeVersionToken(targetVersion.ifBlank { parsed?.version.orEmpty() })

        if (product.isBlank()) {
            _cveLabState.value = CveLabUiState(
                lastError = "أدخل اسم المنتج أو صيغة CPE للبحث في قاعدة NVD."
            )
            return
        }

        _cveLabState.value = CveLabUiState(isEvaluating = true)
        viewModelScope.launch {
            val lookup = nvdManager.lookupAffectedRanges(vendor = vendor, product = product, limit = 150)
            lookup.fold(
                onSuccess = { rules ->
                    if (rules.isEmpty()) {
                        _cveLabState.value = CveLabUiState(
                            isEvaluating = false,
                            lastError = "لم يتم العثور على نطاقات تأثر مطابقة للمنتج '$product' في القاعدة المربوطة."
                        )
                        return@fold
                    }
                    val target = TargetIdentity(vendor, product, version, targetCpe)
                    val results = rules.map { CveEngineV2.evaluate(target, it) }
                        .sortedByDescending { it.riskScore }
                    _cveLabState.value = CveLabUiState(
                        isEvaluating = false,
                        latestResult = results.firstOrNull(),
                        batchResults = results,
                        lastError = null
                    )
                    results.take(25).forEach { res ->
                        repository.saveEvaluation(res.toEntity(asset, source = "NVD_SQLITE"))
                    }
                    _toastMessage.emit("تم تقييم ${results.size} قاعدة من NVD (مرتبة حسب المخاطر) وحفظ أعلى 25 نتيجة.")
                },
                onFailure = { ex ->
                    _cveLabState.value = CveLabUiState(
                        isEvaluating = false,
                        lastError = ex.message ?: "تعذر الاستعلام من قاعدة NVD عبر SAF."
                    )
                }
            )
        }
    }

    fun deleteEvaluation(id: Long) {
        viewModelScope.launch {
            repository.deleteEvaluation(id)
        }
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
        val parsed = if (cpeString.isNotBlank()) CpeParser.parse(cpeString) else null
        viewModelScope.launch {
            repository.saveAsset(
                AssetEntity(
                    name = name.trim(),
                    targetIdentifier = targetIdentifier.trim().ifBlank { name.trim() },
                    assetType = assetType,
                    vendor = vendor.trim().ifBlank { parsed?.vendor.orEmpty() },
                    product = product.trim().ifBlank { parsed?.product.orEmpty() },
                    version = version.trim().ifBlank { parsed?.version.orEmpty() },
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
                    sourceEngine = if (extracted != null) "IDENTITY_V52" else "MANUAL",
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

    // --- Network Diagnostics ---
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
                evaluations = evaluations.value,
                nvdState = nvdState.value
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

    fun computeLatestReportDiff(): ReportDiffSummary? {
        val list = reports.value
        if (list.size < 2) return null
        return ReportBuilder.compareReports(list[0], list[1])
    }

    fun deleteReport(id: Long) {
        viewModelScope.launch {
            repository.deleteReport(id)
            _toastMessage.emit("تم حذف التقرير.")
        }
    }

    override fun onCleared() {
        super.onCleared()
        nvdManager.close()
    }

    private fun CveEvaluationResult.toEntity(asset: AssetEntity?, source: String): CveEvaluationEntity {
        return CveEvaluationEntity(
            cveId = cveId,
            assetId = asset?.id,
            assetName = asset?.name.orEmpty(),
            targetVendor = targetNormalized.vendor,
            targetProduct = targetNormalized.product,
            targetVersion = targetNormalized.version,
            targetCpe = targetNormalized.rawCpe,
            ruleVendor = ruleVendor,
            ruleProduct = ruleProduct,
            versionRangeDesc = versionRangeDescription,
            verdict = verdict.code,
            confidenceScore = confidenceScore,
            severity = severity,
            source = source,
            reasoningTrace = buildString {
                val cvssLabel = cvssScore?.let { " | CVSS ${String.format(java.util.Locale.US, "%.1f", it)}" }.orEmpty()
                appendLine("مؤشر المخاطر: $riskScore/100 ($riskLevel)$cvssLabel")
                append(formatTrace())
            }
        )
    }
}
