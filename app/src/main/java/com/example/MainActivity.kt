package com.example

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.BugReport
import androidx.compose.material.icons.filled.Dashboard
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Storage
import androidx.compose.material.icons.outlined.Assessment
import androidx.compose.material.icons.outlined.BugReport
import androidx.compose.material.icons.outlined.Dashboard
import androidx.compose.material.icons.outlined.Hub
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.ui.CyberLabViewModel
import com.example.ui.CyberTab
import com.example.ui.screens.AssetsAndEvidenceScreen
import com.example.ui.screens.CveEngineScreen
import com.example.ui.screens.DashboardScreen
import com.example.ui.screens.NvdVaultScreen
import com.example.ui.screens.ReportsScreen
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.CyberLabTheme
import com.example.ui.theme.DeckSurface
import com.example.ui.theme.TextSecondary
import com.example.ui.theme.VoidBlack

private data class NavDestination(
    val tab: CyberTab,
    val labelRes: Int,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector,
    val testTag: String
)

private val navDestinations = listOf(
    NavDestination(CyberTab.DASHBOARD, R.string.nav_dashboard, Icons.Filled.Dashboard, Icons.Outlined.Dashboard, "nav_dashboard"),
    NavDestination(CyberTab.NVD, R.string.nav_nvd, Icons.Filled.Storage, Icons.Outlined.Storage, "nav_nvd"),
    NavDestination(CyberTab.CVE, R.string.nav_cve, Icons.Filled.BugReport, Icons.Outlined.BugReport, "nav_cve"),
    NavDestination(CyberTab.ASSETS, R.string.nav_assets, Icons.Filled.Hub, Icons.Outlined.Hub, "nav_assets"),
    NavDestination(CyberTab.REPORTS, R.string.nav_reports, Icons.Filled.Assessment, Icons.Outlined.Assessment, "nav_reports")
)

class MainActivity : ComponentActivity() {
    private val viewModel: CyberLabViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.dark(VoidBlack.toArgb()),
            navigationBarStyle = SystemBarStyle.dark(AbyssSurface.toArgb())
        )
        setContent {
            CyberLabTheme(rtl = true) {
                CyberLabApp(viewModel = viewModel)
            }
        }
    }
}

@Composable
private fun CyberLabApp(viewModel: CyberLabViewModel) {
    val selectedTab by viewModel.selectedTab.collectAsStateWithLifecycle()
    val nvdState by viewModel.nvdState.collectAsStateWithLifecycle()
    val nvdSearchState by viewModel.nvdSearchState.collectAsStateWithLifecycle()
    val assets by viewModel.assets.collectAsStateWithLifecycle()
    val evidenceItems by viewModel.evidenceItems.collectAsStateWithLifecycle()
    val evaluations by viewModel.evaluations.collectAsStateWithLifecycle()
    val reports by viewModel.reports.collectAsStateWithLifecycle()
    val unifiedSummary by viewModel.unifiedSummary.collectAsStateWithLifecycle()
    val cveLabState by viewModel.cveLabState.collectAsStateWithLifecycle()
    val networkSnapshot by viewModel.networkSnapshot.collectAsStateWithLifecycle()
    val dnsResult by viewModel.dnsResult.collectAsStateWithLifecycle()
    val isDnsLoading by viewModel.isDnsLoading.collectAsStateWithLifecycle()
    val portScanResult by viewModel.portScanResult.collectAsStateWithLifecycle()
    val isPortScanning by viewModel.isPortScanning.collectAsStateWithLifecycle()
    val webFingerprintResult by viewModel.webFingerprintResult.collectAsStateWithLifecycle()
    val isWebFingerprinting by viewModel.isWebFingerprinting.collectAsStateWithLifecycle()

    val snackbarHostState = remember { SnackbarHostState() }

    // Android SAF picker for NVD SQLite database (e.g., cve_full_2026.db) without storage permissions
    val safPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            viewModel.connectNvdDatabase(uri)
        }
    }

    val openNvdPicker: () -> Unit = {
        safPickerLauncher.launch(arrayOf("*/*"))
    }

    LaunchedEffect(Unit) {
        viewModel.toastMessage.collect { msg ->
            snackbarHostState.showSnackbar(msg)
        }
    }

    BackHandler(enabled = selectedTab != CyberTab.DASHBOARD) {
        viewModel.selectTab(CyberTab.DASHBOARD)
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 720.dp

        Scaffold(
            modifier = Modifier.fillMaxSize(),
            containerColor = VoidBlack,
            contentWindowInsets = WindowInsets.safeDrawing,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(
                        containerColor = AbyssSurface,
                        tonalElevation = 0.dp
                    ) {
                        navDestinations.forEach { dest ->
                            val isSelected = selectedTab == dest.tab
                            NavigationBarItem(
                                selected = isSelected,
                                onClick = { viewModel.selectTab(dest.tab) },
                                modifier = Modifier.testTag(dest.testTag),
                                icon = {
                                    Icon(
                                        imageVector = if (isSelected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(dest.labelRes),
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = CyanPulse,
                                    selectedTextColor = CyanPulse,
                                    indicatorColor = CyanContainer,
                                    unselectedIconColor = TextSecondary,
                                    unselectedTextColor = TextSecondary
                                )
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(
                        containerColor = DeckSurface,
                        modifier = Modifier
                            .fillMaxHeight()
                            .windowInsetsPadding(WindowInsets(0))
                    ) {
                        navDestinations.forEach { dest ->
                            val isSelected = selectedTab == dest.tab
                            NavigationRailItem(
                                selected = isSelected,
                                onClick = { viewModel.selectTab(dest.tab) },
                                modifier = Modifier.testTag(dest.testTag),
                                icon = {
                                    Icon(
                                        imageVector = if (isSelected) dest.selectedIcon else dest.unselectedIcon,
                                        contentDescription = stringResource(dest.labelRes)
                                    )
                                },
                                label = {
                                    Text(
                                        text = stringResource(dest.labelRes),
                                        style = MaterialTheme.typography.labelSmall,
                                        maxLines = 1
                                    )
                                },
                                colors = NavigationRailItemDefaults.colors(
                                    selectedIconColor = CyanPulse,
                                    selectedTextColor = CyanPulse,
                                    indicatorColor = CyanContainer,
                                    unselectedIconColor = TextSecondary,
                                    unselectedTextColor = TextSecondary
                                )
                            )
                        }
                    }
                }

                Box(modifier = Modifier.weight(1f).fillMaxHeight()) {
                    when (selectedTab) {
                        CyberTab.DASHBOARD -> DashboardScreen(
                            nvdState = nvdState,
                            assets = assets,
                            evidenceItems = evidenceItems,
                            evaluations = evaluations,
                            reports = reports,
                            unifiedSummary = unifiedSummary,
                            networkSnapshot = networkSnapshot,
                            onNavigate = { viewModel.selectTab(it) },
                            onPickNvdFile = openNvdPicker
                        )

                        CyberTab.NVD -> NvdVaultScreen(
                            nvdState = nvdState,
                            searchState = nvdSearchState,
                            onPickNvdFile = openNvdPicker,
                            onRecheck = { viewModel.recheckNvdDatabase() },
                            onDisconnect = { viewModel.disconnectNvdDatabase() },
                            onSearch = { viewModel.searchNvd(it) }
                        )

                        CyberTab.CVE -> CveEngineScreen(
                            nvdState = nvdState,
                            assets = assets,
                            evaluations = evaluations,
                            labState = cveLabState,
                            onEvaluateManual = { asset, tv, tp, tver, tcpe, cve, rv, rp, ex, si, se, ei, ee, sev ->
                                viewModel.evaluateManualRule(
                                    asset, tv, tp, tver, tcpe, cve, rv, rp, ex, si, se, ei, ee, sev
                                )
                            },
                            onEvaluateAgainstNvd = { asset, tv, tp, tver, tcpe ->
                                viewModel.evaluateAgainstNvdDatabase(asset, tv, tp, tver, tcpe)
                            },
                            onDeleteEvaluation = { viewModel.deleteEvaluation(it) },
                            onGoToNvd = { viewModel.selectTab(CyberTab.NVD) }
                        )

                        CyberTab.ASSETS -> AssetsAndEvidenceScreen(
                            assets = assets,
                            evidenceItems = evidenceItems,
                            unifiedSummary = unifiedSummary,
                            networkSnapshot = networkSnapshot,
                            dnsResult = dnsResult,
                            isDnsLoading = isDnsLoading,
                            portScanResult = portScanResult,
                            isPortScanning = isPortScanning,
                            webFingerprintResult = webFingerprintResult,
                            isWebFingerprinting = isWebFingerprinting,
                            onAddAsset = { n, t, ty, v, p, ver, cpe, no ->
                                viewModel.addAsset(n, t, ty, v, p, ver, cpe, no)
                            },
                            onDeleteAsset = { viewModel.deleteAsset(it) },
                            onAddEvidence = { a, c, k, valStr, no ->
                                viewModel.addEvidence(a, c, k, valStr, no)
                            },
                            onDeleteEvidence = { viewModel.deleteEvidence(it) },
                            onRefreshNetwork = { viewModel.refreshNetworkSnapshot() },
                            onLookupDns = { viewModel.runDnsLookup(it) },
                            onRunPortScan = { host, ports -> viewModel.runPortScan(host, ports) },
                            onSavePortEvidence = { host, pf -> viewModel.savePortFindingAsEvidence(host, pf) },
                            onRunWebFingerprint = { url -> viewModel.runWebFingerprint(url) },
                            onSaveWebEvidence = { fp -> viewModel.saveWebFingerprintAsEvidence(fp) }
                        )

                        CyberTab.REPORTS -> ReportsScreen(
                            reports = reports,
                            onGenerateReport = { title, scope ->
                                viewModel.generateReport(title, scope)
                            },
                            onExportHtml = { uri, report -> viewModel.exportReportHtml(uri, report) },
                            onExportJson = { uri, report -> viewModel.exportReportJson(uri, report) },
                            onExportPdf = { uri, report -> viewModel.exportReportPdf(uri, report) },
                            onDeleteReport = { viewModel.deleteReport(it) }
                        )
                    }
                }
            }
        }
    }
}
