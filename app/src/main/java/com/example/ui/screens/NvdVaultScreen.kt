package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.LinkOff
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.TableChart
import androidx.compose.material.icons.outlined.Terminal
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.nvd.NvdConnectionState
import com.example.domain.nvd.NvdConnectionStatus
import com.example.domain.nvd.NvdDatabaseManager
import com.example.domain.nvd.formatBytes
import com.example.ui.NvdSearchUiState
import com.example.ui.components.CyberCard
import com.example.ui.components.LtrTechText
import com.example.ui.components.SectionHeader
import com.example.ui.components.StatusPill
import com.example.ui.theme.AbyssSurface
import com.example.ui.theme.AmberContainer
import com.example.ui.theme.AmberSoft
import com.example.ui.theme.CrimsonContainer
import com.example.ui.theme.CrimsonSoft
import com.example.ui.theme.CyanContainer
import com.example.ui.theme.CyanPulse
import com.example.ui.theme.EmeraldContainer
import com.example.ui.theme.EmeraldSoft
import com.example.ui.theme.HairlineBorder
import com.example.ui.theme.OnCyanDark
import com.example.ui.theme.SlateContainer
import com.example.ui.theme.SlateNoMatch
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun NvdVaultScreen(
    nvdState: NvdConnectionState,
    searchState: NvdSearchUiState,
    onPickNvdFile: () -> Unit,
    onRecheck: () -> Unit,
    onDisconnect: () -> Unit,
    onSearch: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    var queryInput by remember(searchState.query) { mutableStateOf(searchState.query) }
    var showLog by remember { mutableStateOf(true) }

    Box(
        modifier = modifier.fillMaxSize(),
        contentAlignment = Alignment.TopCenter
    ) {
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .widthIn(max = 760.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            // Header
            item {
                Column {
                    Text(
                        text = "قاعدة NVD المحلية (Android SAF)",
                        style = MaterialTheme.typography.headlineMedium,
                        color = TextPrimary
                    )
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "وصول موحّد بوضع القراءة فقط عبر واصف الملف دون نسخ القاعدة ذات حجم 14GB.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = TextSecondary
                    )
                }
            }

            // Unlinked Vault Hero
            if (nvdState.status == NvdConnectionStatus.UNLINKED) {
                item {
                    CyberCard(borderColor = CyanPulse.copy(alpha = 0.35f)) {
                        Image(
                            painter = painterResource(id = R.drawable.img_nvd_vault),
                            contentDescription = stringResource(R.string.cd_nvd_vault),
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(168.dp)
                                .clip(RoundedCornerShape(12.dp))
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        Text(
                            text = stringResource(R.string.saf_unlinked_title),
                            style = MaterialTheme.typography.titleLarge,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = stringResource(R.string.saf_unlinked_body),
                            style = MaterialTheme.typography.bodyMedium,
                            color = TextSecondary
                        )
                        Spacer(modifier = Modifier.height(14.dp))
                        Button(
                            onClick = onPickNvdFile,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("nvd_pick_saf_button"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyanPulse,
                                contentColor = OnCyanDark
                            ),
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Outlined.FolderOpen, contentDescription = null)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = stringResource(R.string.saf_pick_button),
                                style = MaterialTheme.typography.labelLarge
                            )
                        }
                    }
                }
            } else {
                // Active / Error Connection Telemetry Card
                item {
                    val (label, fg, bg) = when (nvdState.status) {
                        NvdConnectionStatus.READY -> Triple("مربوط وجاهز", EmeraldSoft, EmeraldContainer)
                        NvdConnectionStatus.SCHEMA_PARTIAL -> Triple("مخطط جزئي", AmberSoft, AmberContainer)
                        NvdConnectionStatus.CONNECTING -> Triple("جارٍ الفحص...", CyanPulse, CyanContainer)
                        else -> Triple("خطأ اتصال", CrimsonSoft, CrimsonContainer)
                    }

                    CyberCard(borderColor = fg.copy(alpha = 0.4f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.weight(1f)
                            ) {
                                if (nvdState.status == NvdConnectionStatus.CONNECTING) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(22.dp),
                                        color = CyanPulse,
                                        strokeWidth = 2.dp
                                    )
                                } else {
                                    Icon(
                                        imageVector = if (nvdState.status == NvdConnectionStatus.ERROR)
                                            Icons.Outlined.ErrorOutline else Icons.Outlined.Storage,
                                        contentDescription = null,
                                        tint = fg,
                                        modifier = Modifier.size(24.dp)
                                    )
                                }
                                Spacer(modifier = Modifier.width(10.dp))
                                Column {
                                    Text(
                                        text = nvdState.displayName ?: "cve_full_2026.db",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = TextPrimary
                                    )
                                    Text(
                                        text = "الحجم: ${formatBytes(nvdState.fileSizeBytes)} · المنسوخ: 0 B",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextSecondary
                                    )
                                }
                            }
                            StatusPill(label = label, color = fg, containerColor = bg)
                        }

                        if (!nvdState.errorMessage.isNullOrBlank()) {
                            Spacer(modifier = Modifier.height(10.dp))
                            Surface(
                                shape = RoundedCornerShape(10.dp),
                                color = CrimsonContainer,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Column(modifier = Modifier.padding(10.dp)) {
                                    nvdState.errorCode?.let {
                                        LtrTechText(text = "ERROR: $it", color = CrimsonSoft)
                                        Spacer(modifier = Modifier.height(3.dp))
                                    }
                                    Text(
                                        text = nvdState.errorMessage,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextPrimary
                                    )
                                }
                            }
                        }

                        Spacer(modifier = Modifier.height(12.dp))
                        KeyValueMonoRow("FD Path", nvdState.fdPath ?: "-")
                        Spacer(modifier = Modifier.height(6.dp))
                        KeyValueMonoRow("SQLite Header", if (nvdState.sqliteHeaderValid) "VALID (format 3)" else "UNVERIFIED")
                        Spacer(modifier = Modifier.height(6.dp))
                        KeyValueMonoRow("Access Mode", if (nvdState.readOnlyConfirmed) "OPEN_READONLY (0 B copied)" else "PENDING")
                        Spacer(modifier = Modifier.height(6.dp))
                        KeyValueMonoRow("Schema Mode", nvdState.schemaMode.labelAr)
                        nvdState.activeRangeTable?.let {
                            Spacer(modifier = Modifier.height(6.dp))
                            KeyValueMonoRow("Range Table", it)
                        }
                        nvdState.cvssTableName?.let {
                            Spacer(modifier = Modifier.height(6.dp))
                            KeyValueMonoRow("CVSS Table", it)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        KeyValueMonoRow("Indexes / FTS5", "${nvdState.totalIndexes} idx · ${nvdState.fts5Tables.size} FTS5")
                        if (nvdState.vulnerabilityCountEstimate != null) {
                            Spacer(modifier = Modifier.height(6.dp))
                            KeyValueMonoRow("vulnerabilities (max rowid)", nvdState.vulnerabilityCountEstimate.toString())
                        }

                        Spacer(modifier = Modifier.height(14.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilledTonalButton(
                                onClick = onRecheck,
                                modifier = Modifier
                                    .weight(1f)
                                    .testTag("nvd_recheck_button"),
                                colors = ButtonDefaults.filledTonalButtonColors(
                                    containerColor = CyanContainer,
                                    contentColor = CyanPulse
                                )
                            ) {
                                Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("فحص", style = MaterialTheme.typography.labelLarge)
                            }
                            OutlinedButton(
                                onClick = onPickNvdFile,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("تغيير", style = MaterialTheme.typography.labelLarge, color = TextPrimary)
                            }
                            IconButton(
                                onClick = onDisconnect,
                                modifier = Modifier.testTag("nvd_disconnect_button")
                            ) {
                                Icon(
                                    Icons.Outlined.LinkOff,
                                    contentDescription = stringResource(R.string.saf_disconnect_button),
                                    tint = CrimsonSoft
                                )
                            }
                        }
                    }
                }
            }

            // Real SQLite Search (only enabled when DB is open)
            if (nvdState.status == NvdConnectionStatus.READY || nvdState.status == NvdConnectionStatus.SCHEMA_PARTIAL) {
                item {
                    CyberCard {
                        SectionHeader(
                            title = "بحث مباشر في قاعدة NVD",
                            icon = Icons.Outlined.Search,
                            subtitle = if (nvdState.fts5Tables.isNotEmpty()) {
                                "بحث FTS5 سريع ومُعامل مع ربط تلقائي لدرجات CVSS (حتى 50 نتيجة)"
                            } else {
                                "استعلام SQLite مُعامل يدعم بادئة CVE المفهرسة وربط CVSS (حتى 50 نتيجة)"
                            }
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = queryInput,
                            onValueChange = { queryInput = it },
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("nvd_search_input"),
                            placeholder = {
                                Text(
                                    text = stringResource(R.string.nvd_search_hint),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = TextSecondary
                                )
                            },
                            singleLine = true,
                            shape = RoundedCornerShape(12.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = CyanPulse,
                                unfocusedBorderColor = HairlineBorder,
                                focusedContainerColor = AbyssSurface,
                                unfocusedContainerColor = AbyssSurface
                            ),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Search),
                            keyboardActions = KeyboardActions(onSearch = { onSearch(queryInput) }),
                            trailingIcon = {
                                if (queryInput.isNotEmpty()) {
                                    IconButton(onClick = {
                                        queryInput = ""
                                        onSearch("")
                                    }) {
                                        Icon(
                                            Icons.Outlined.Close,
                                            contentDescription = stringResource(R.string.cd_close),
                                            tint = TextSecondary
                                        )
                                    }
                                }
                            }
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Button(
                            onClick = { onSearch(queryInput) },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("nvd_search_submit"),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyanPulse,
                                contentColor = OnCyanDark
                            ),
                            enabled = !searchState.isSearching && queryInput.isNotBlank()
                        ) {
                            if (searchState.isSearching) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(18.dp),
                                    color = OnCyanDark,
                                    strokeWidth = 2.dp
                                )
                            } else {
                                Icon(Icons.Outlined.Search, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(6.dp))
                                Text("تنفيذ البحث", style = MaterialTheme.typography.labelLarge)
                            }
                        }

                        if (!searchState.errorMessage.isNullOrBlank()) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = searchState.errorMessage,
                                style = MaterialTheme.typography.bodySmall,
                                color = CrimsonSoft
                            )
                        } else if (searchState.hasSearched && searchState.hits.isEmpty() && !searchState.isSearching) {
                            Spacer(modifier = Modifier.height(8.dp))
                            Text(
                                text = "لا توجد نتائج مطابقة للاستعلام في جدول vulnerabilities.",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                        }
                    }
                }

                items(searchState.hits, key = { "${it.cveId}_${it.published}" }) { hit ->
                    CyberCard(borderColor = HairlineBorder) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            LtrTechText(text = hit.cveId, color = CyanPulse)
                            StatusPill(
                                label = if (hit.score.isNotBlank()) "${hit.severity} · ${hit.score}" else hit.severity,
                                color = when (hit.severity.uppercase()) {
                                    "CRITICAL" -> CrimsonSoft
                                    "HIGH" -> AmberSoft
                                    else -> SlateNoMatch
                                },
                                containerColor = when (hit.severity.uppercase()) {
                                    "CRITICAL" -> CrimsonContainer
                                    "HIGH" -> AmberContainer
                                    else -> SlateContainer
                                },
                                showDot = false
                            )
                        }
                        if (hit.description.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = hit.description,
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary,
                                maxLines = 4
                            )
                        }
                        if (hit.published.isNotBlank()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            LtrTechText(text = "Published: ${hit.published}", color = TextSecondary)
                        }
                    }
                }
            }

            // Core Schema Verification Matrix
            item {
                CyberCard {
                    SectionHeader(
                        title = "تحقق جداول NVD الأساسية",
                        icon = Icons.Outlined.TableChart,
                        subtitle = "فحص تلقائي عبر sqlite_master و PRAGMA table_info"
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    val detectedNames = nvdState.tables.map { it.name.lowercase() }.toSet()
                    NvdDatabaseManager.EXPECTED_CORE_TABLES.forEach { tableName ->
                        val found = tableName in detectedNames
                        val colCount = nvdState.tables.firstOrNull { it.name.equals(tableName, true) }?.columns?.size ?: 0
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 5.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = if (found) Icons.Outlined.CheckCircle else Icons.Outlined.TableChart,
                                    contentDescription = null,
                                    tint = if (found) EmeraldSoft else SlateNoMatch,
                                    modifier = Modifier.size(16.dp)
                                )
                                Spacer(modifier = Modifier.width(8.dp))
                                LtrTechText(text = tableName, color = if (found) TextPrimary else TextSecondary)
                            }
                            Text(
                                text = if (found) "$colCount عمود" else if (nvdState.status == NvdConnectionStatus.UNLINKED) "بانتظار الربط" else "غير موجود",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (found) EmeraldSoft else TextSecondary
                            )
                        }
                    }
                }
            }

            // SAF Technical Fix Explanation & Diagnostic Log
            item {
                CyberCard {
                    SectionHeader(
                        title = "حل مشكلة /proc/self/fd/N وسجل SAF",
                        icon = Icons.Outlined.Terminal,
                        subtitle = "تجاوز Path.resolve() و is_file() باستخدام ParcelFileDescriptor",
                        trailing = {
                            OutlinedButton(onClick = { showLog = !showLog }) {
                                Text(
                                    text = if (showLog) "إخفاء" else "عرض",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = CyanPulse
                                )
                            }
                        }
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "يتحقق CYBER LAB من ترويسة SQLite عبر Os.pread مباشرةً على واصف الملف المفتوح بوضع القراءة فقط، ويبقي ParcelFileDescriptor نشطاً طوال الجلسة لمنع integration_error أو النسخ غير الضروري.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    AnimatedVisibility(visible = showLog && nvdState.diagnosticLog.isNotEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = AbyssSurface,
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 10.dp)
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                nvdState.diagnosticLog.forEach { entry ->
                                    Text(
                                        text = "› $entry",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = CyanPulse
                                    )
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
private fun KeyValueMonoRow(label: String, value: String) {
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
        LtrTechText(
            text = value,
            color = TextPrimary,
            maxLines = 1,
            modifier = Modifier.weight(1f, fill = false)
        )
    }
}
