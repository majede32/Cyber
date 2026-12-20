package com.example.domain.nvd

import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.Os
import com.example.domain.cve.AffectedRangeRule
import com.example.domain.cve.RiskScorer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.Closeable
import java.nio.charset.StandardCharsets

enum class NvdConnectionStatus {
    UNLINKED,
    CONNECTING,
    READY,
    SCHEMA_PARTIAL,
    ERROR
}

enum class NvdSchemaMode(val labelAr: String) {
    UNKNOWN("غير محدد"),
    RELATIONAL("مترابط (JOIN)"),
    FLAT("مسطّح (مباشر)"),
    HYBRID("هجين (مترابط/مسطّح)")
}

data class NvdTableInfo(
    val name: String,
    val columns: List<String>,
    val isExpectedCore: Boolean,
    val isFts5: Boolean = false,
    val indexCount: Int = 0
)

data class NvdSearchHit(
    val cveId: String,
    val description: String,
    val severity: String,
    val score: String,
    val published: String,
    val vector: String = ""
)

data class NvdConnectionState(
    val status: NvdConnectionStatus = NvdConnectionStatus.UNLINKED,
    val uriString: String? = null,
    val displayName: String? = null,
    val fileSizeBytes: Long = -1L,
    val fdPath: String? = null,
    val sqliteHeaderValid: Boolean = false,
    val readOnlyConfirmed: Boolean = false,
    val copiedBytes: Long = 0L, // Always 0 — zero-copy SAF access
    val tables: List<NvdTableInfo> = emptyList(),
    val missingCoreTables: List<String> = emptyList(),
    val vulnerabilityCountEstimate: Long? = null,
    val schemaMode: NvdSchemaMode = NvdSchemaMode.UNKNOWN,
    val activeRangeTable: String? = null,
    val cvssTableName: String? = null,
    val fts5Tables: List<String> = emptyList(),
    val totalIndexes: Int = 0,
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val lastCheckedAt: Long? = null,
    val diagnosticLog: List<String> = emptyList()
)

private class ActiveSqliteSession(
    val pfd: ParcelFileDescriptor,
    val database: SQLiteDatabase,
    val fdPath: String,
    val uriString: String
) : Closeable {
    fun isHealthy(): Boolean =
        runCatching { database.isOpen && pfd.fileDescriptor.valid() }.getOrDefault(false)

    override fun close() {
        runCatching { database.close() }
        runCatching { pfd.close() }
    }
}

private data class CvssJoinInfo(
    val tableName: String,
    val fkCol: String,
    val pkCol: String,
    val scoreCol: String?,
    val severityCol: String?,
    val vectorCol: String?
)

/**
 * Copy-free, strictly read-only Android SAF SQLite bridge for large NVD databases (e.g. 14GB cve_full_2026.db).
 * Supports BOTH normalized relational schemas (vulnerabilities + vendors + products + affected_ranges + CVSS)
 * AND flat range tables, plus FTS5 detection and automatic SQLite session health verification.
 */
class NvdDatabaseManager(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    private val sessionMutex = Mutex()
    private var activeSession: ActiveSqliteSession? = null

    private val _state = MutableStateFlow(NvdConnectionState())
    val state: StateFlow<NvdConnectionState> = _state.asStateFlow()

    companion object {
        private const val PREFS_NAME = "cyber_lab_saf_prefs"
        private const val KEY_NVD_URI = "nvd_db_uri"
        private val SQLITE_MAGIC = "SQLite format 3\u0000".toByteArray(StandardCharsets.US_ASCII)

        val EXPECTED_CORE_TABLES = listOf(
            "vulnerabilities",
            "vendors",
            "products",
            "nvd_affected_ranges",
            "nvd_cpe_matches"
        )

        private val RANGE_TABLE_CANDIDATES = listOf(
            "nvd_affected_ranges",
            "affected_ranges",
            "nvd_cpe_matches",
            "cpe_matches",
            "vulnerability_products"
        )

        private val CVSS_TABLE_CANDIDATES = listOf(
            "cvss_metrics",
            "cve_cvss",
            "vulnerability_cvss",
            "nvd_cvss",
            "metrics"
        )
    }

    suspend fun restorePersistedConnection() {
        val saved = prefs.getString(KEY_NVD_URI, null) ?: return
        val uri = runCatching { Uri.parse(saved) }.getOrNull() ?: return
        connectToUri(uri, takePermission = false)
    }

    suspend fun connectToUri(uri: Uri, takePermission: Boolean = true) = withContext(Dispatchers.IO) {
        val log = mutableListOf<String>()
        _state.value = _state.value.copy(
            status = NvdConnectionStatus.CONNECTING,
            uriString = uri.toString(),
            errorCode = null,
            errorMessage = null,
            diagnosticLog = listOf("بدء فتح الرابط عبر Android SAF (وضع القراءة فقط)...")
        )

        if (takePermission) {
            try {
                context.contentResolver.takePersistableUriPermission(
                    uri,
                    Intent.FLAG_GRANT_READ_URI_PERMISSION
                )
                log.add("تم تثبيت صلاحية القراءة الدائمة للرابط.")
            } catch (e: SecurityException) {
                log.add("تنبيه: لم يمنح المزوّد صلاحية دائمة (${e.message ?: "SecurityException"}).")
            }
        }

        val metadata = queryMetadata(uri)
        log.add("اسم الملف: ${metadata.first ?: "غير معروف"} | الحجم: ${formatBytes(metadata.second)}")

        sessionMutex.withLock {
            closeSessionLocked()

            var pfd: ParcelFileDescriptor? = null
            var db: SQLiteDatabase? = null
            try {
                pfd = context.contentResolver.openFileDescriptor(uri, "r")
                    ?: throw IllegalStateException("ContentResolver أعاد واصف ملف فارغ (null).")

                val fdNum = pfd.fd
                val fdPath = "/proc/self/fd/$fdNum"
                val statSize = if (pfd.statSize > 0L) pfd.statSize else metadata.second
                log.add("تم فتح واصف الملف FD=$fdNum (تجاوز Path.resolve/is_file).")

                val headerBytes = ByteArray(SQLITE_MAGIC.size)
                val bytesRead = Os.pread(pfd.fileDescriptor, headerBytes, 0, SQLITE_MAGIC.size, 0L)
                val headerOk = bytesRead == SQLITE_MAGIC.size && headerBytes.contentEquals(SQLITE_MAGIC)
                if (!headerOk) {
                    throw IllegalArgumentException("ترويسة الملف لا تطابق SQLite format 3 (تأكد من اختيار ملف .db صحيح).")
                }
                log.add("تم التحقق من ترويسة SQLite format 3 عبر Os.pread دون نسخ.")

                val flags = SQLiteDatabase.OPEN_READONLY or SQLiteDatabase.NO_LOCALIZED_COLLATORS
                db = try {
                    SQLiteDatabase.openDatabase(fdPath, null, flags)
                } catch (primaryEx: SQLiteException) {
                    log.add("محاولة الفتح المباشر تعذرت (${primaryEx.message}); تجربة وضع القراءة غير القابل للتغيير...")
                    val fallbackPath = "file://$fdPath?mode=ro&immutable=1"
                    SQLiteDatabase.openDatabase(fallbackPath, null, flags)
                }
                log.add("تم فتح SQLite بوضع OPEN_READONLY مع 0 بايت منسوخة.")

                val tables = inspectSchema(db)
                val tableNamesLower = tables.map { it.name.lowercase() }.toSet()
                val missing = EXPECTED_CORE_TABLES.filter { it !in tableNamesLower }
                val fts5Tables = tables.filter { it.isFts5 }.map { it.name }
                val totalIndexes = tables.sumOf { it.indexCount }

                val rangeTable = findRangeTable(tables)
                val cvssInfo = detectCvssTable(tables)
                val schemaMode = detectSchemaMode(tables, rangeTable)

                log.add("الجداول المكتشفة: ${tables.size} جدول (الفهارس: $totalIndexes · FTS5: ${fts5Tables.size}).")
                log.add("نمط المخطط المكتشف: ${schemaMode.labelAr}${rangeTable?.let { " | جدول النطاقات: ${it.name}" }.orEmpty()}.")
                if (cvssInfo != null) {
                    log.add("تم اكتشاف جدول CVSS منفصل: ${cvssInfo.tableName}.")
                }

                val vulnCount = if ("vulnerabilities" in tableNamesLower) {
                    safeQuickCount(db, "vulnerabilities")
                } else null
                if (vulnCount != null) {
                    log.add("تقدير/عدد صفوف جدول vulnerabilities: $vulnCount")
                }

                activeSession = ActiveSqliteSession(
                    pfd = pfd,
                    database = db,
                    fdPath = fdPath,
                    uriString = uri.toString()
                )
                prefs.edit().putString(KEY_NVD_URI, uri.toString()).apply()

                _state.value = NvdConnectionState(
                    status = if (missing.isEmpty() || schemaMode != NvdSchemaMode.UNKNOWN) {
                        if (missing.isEmpty()) NvdConnectionStatus.READY else NvdConnectionStatus.SCHEMA_PARTIAL
                    } else {
                        NvdConnectionStatus.SCHEMA_PARTIAL
                    },
                    uriString = uri.toString(),
                    displayName = metadata.first ?: uri.lastPathSegment ?: "nvd_database.db",
                    fileSizeBytes = statSize,
                    fdPath = fdPath,
                    sqliteHeaderValid = true,
                    readOnlyConfirmed = db.isReadOnly,
                    copiedBytes = 0L,
                    tables = tables,
                    missingCoreTables = missing,
                    vulnerabilityCountEstimate = vulnCount,
                    schemaMode = schemaMode,
                    activeRangeTable = rangeTable?.name,
                    cvssTableName = cvssInfo?.tableName,
                    fts5Tables = fts5Tables,
                    totalIndexes = totalIndexes,
                    errorCode = null,
                    errorMessage = null,
                    lastCheckedAt = System.currentTimeMillis(),
                    diagnosticLog = log
                )
            } catch (e: SecurityException) {
                runCatching { db?.close() }
                runCatching { pfd?.close() }
                log.add("فشل الصلاحية: ${e.message}")
                _state.value = NvdConnectionState(
                    status = NvdConnectionStatus.ERROR,
                    uriString = uri.toString(),
                    displayName = metadata.first,
                    fileSizeBytes = metadata.second,
                    errorCode = "PERMISSION_DENIED",
                    errorMessage = "تم رفض صلاحية الوصول للرابط أو تم إلغاؤها من النظام.",
                    lastCheckedAt = System.currentTimeMillis(),
                    diagnosticLog = log
                )
            } catch (e: IllegalArgumentException) {
                runCatching { db?.close() }
                runCatching { pfd?.close() }
                log.add("ملف غير صالح: ${e.message}")
                _state.value = NvdConnectionState(
                    status = NvdConnectionStatus.ERROR,
                    uriString = uri.toString(),
                    displayName = metadata.first,
                    fileSizeBytes = metadata.second,
                    errorCode = "INVALID_SQLITE_HEADER",
                    errorMessage = e.message ?: "الملف المختار ليس قاعدة SQLite صالحة.",
                    lastCheckedAt = System.currentTimeMillis(),
                    diagnosticLog = log
                )
            } catch (e: Exception) {
                runCatching { db?.close() }
                runCatching { pfd?.close() }
                log.add("خطأ فتح SQLite عبر SAF: ${e.javaClass.simpleName} — ${e.message}")
                _state.value = NvdConnectionState(
                    status = NvdConnectionStatus.ERROR,
                    uriString = uri.toString(),
                    displayName = metadata.first,
                    fileSizeBytes = metadata.second,
                    errorCode = "SQLITE_OPEN_ERROR",
                    errorMessage = e.message ?: "تعذر فتح قاعدة SQLite عبر واصف الملف.",
                    lastCheckedAt = System.currentTimeMillis(),
                    diagnosticLog = log
                )
            }
        }
    }

    suspend fun disconnect() = withContext(Dispatchers.IO) {
        sessionMutex.withLock {
            closeSessionLocked()
        }
        prefs.edit().remove(KEY_NVD_URI).apply()
        _state.value = NvdConnectionState(status = NvdConnectionStatus.UNLINKED)
    }

    suspend fun recheck() = withContext(Dispatchers.IO) {
        val currentUri = _state.value.uriString ?: prefs.getString(KEY_NVD_URI, null) ?: return@withContext
        connectToUri(Uri.parse(currentUri), takePermission = false)
    }

    /**
     * Searches vulnerabilities using:
     * 1) Fast indexed prefix search when query starts with "CVE-"
     * 2) FTS5 MATCH when a virtual FTS5 table for vulnerabilities is present
     * 3) Parameterized fallback LIKE query with CVSS JOIN if available
     */
    suspend fun searchVulnerabilities(query: String, limit: Int = 50): Result<List<NvdSearchHit>> =
        withContext(Dispatchers.IO) {
            val trimmed = query.trim()
            if (trimmed.isEmpty()) return@withContext Result.success(emptyList())

            val db = ensureHealthyDatabase()
                ?: return@withContext Result.failure(IllegalStateException("قاعدة NVD غير مربوطة أو انتهت صلاحية SAF."))

            sessionMutex.withLock {
                val tables = _state.value.tables
                val vulnTable = tables.firstOrNull { it.name.equals("vulnerabilities", true) }
                    ?: return@withContext Result.failure(IllegalStateException("جدول vulnerabilities غير موجود في هذه القاعدة."))

                val cols = vulnTable.columns.map { it.lowercase() }
                val pkCol = pickColumn(cols, listOf("id", "vulnerability_id", "vuln_id", "cve_id"))
                val idCol = pickColumn(cols, listOf("cve_id", "cve", "id"))
                    ?: return@withContext Result.failure(IllegalStateException("لم يتم العثور على عمود معرّف CVE."))
                val descCol = pickColumn(cols, listOf("description", "summary", "desc_en", "title"))
                val sevCol = pickColumn(cols, listOf("severity", "cvss_severity", "base_severity"))
                val scoreCol = pickColumn(cols, listOf("cvss_score", "base_score", "score", "cvss_v3_score"))
                val vectorCol = pickColumn(cols, listOf("cvss_vector", "vector_string", "vector"))
                val pubCol = pickColumn(cols, listOf("published", "published_date", "created_at"))

                val cvssJoin = if (scoreCol == null || sevCol == null) detectCvssTable(tables) else null
                val joinClause = if (cvssJoin != null && pkCol != null) {
                    "LEFT JOIN `${cvssJoin.tableName}` cv ON cv.`${cvssJoin.fkCol}` = v.`$pkCol`"
                } else ""

                val selectScore = scoreCol?.let { "v.`$it`" } ?: cvssJoin?.scoreCol?.let { "cv.`$it`" } ?: "NULL"
                val selectSev = sevCol?.let { "v.`$it`" } ?: cvssJoin?.severityCol?.let { "cv.`$it`" } ?: "''"
                val selectVec = vectorCol?.let { "v.`$it`" } ?: cvssJoin?.vectorCol?.let { "cv.`$it`" } ?: "''"
                val selectDesc = descCol?.let { "v.`$it`" } ?: "''"
                val selectPub = pubCol?.let { "v.`$it`" } ?: "''"

                val ftsTable = tables.firstOrNull {
                    it.isFts5 && (it.name.contains("vuln", true) || it.name.contains("cve", true))
                }

                val isCvePrefix = Regex("""^CVE-\d{4}""", RegexOption.IGNORE_CASE).containsMatchIn(trimmed)
                val safeLimit = limit.coerceIn(1, 200)

                val hits = mutableListOf<NvdSearchHit>()
                try {
                    val sql: String
                    val args: Array<String>

                    if (isCvePrefix) {
                        sql = """
                            SELECT v.`$idCol`, $selectDesc, $selectSev, $selectScore, $selectPub, $selectVec
                            FROM `${vulnTable.name}` v
                            $joinClause
                            WHERE v.`$idCol` LIKE ?
                            LIMIT $safeLimit
                        """.trimIndent()
                        args = arrayOf("${trimmed.uppercase()}%")
                    } else if (ftsTable != null && pkCol != null) {
                        val ftsToken = sanitizeFtsQuery(trimmed)
                        sql = """
                            SELECT v.`$idCol`, $selectDesc, $selectSev, $selectScore, $selectPub, $selectVec
                            FROM `${ftsTable.name}` f
                            JOIN `${vulnTable.name}` v ON v.rowid = f.rowid
                            $joinClause
                            WHERE `${ftsTable.name}` MATCH ?
                            LIMIT $safeLimit
                        """.trimIndent()
                        args = arrayOf(ftsToken)
                    } else {
                        val whereClause = if (descCol != null) {
                            "v.`$idCol` LIKE ? OR v.`$descCol` LIKE ?"
                        } else {
                            "v.`$idCol` LIKE ?"
                        }
                        sql = """
                            SELECT v.`$idCol`, $selectDesc, $selectSev, $selectScore, $selectPub, $selectVec
                            FROM `${vulnTable.name}` v
                            $joinClause
                            WHERE $whereClause
                            LIMIT $safeLimit
                        """.trimIndent()
                        args = if (descCol != null) {
                            arrayOf("%$trimmed%", "%$trimmed%")
                        } else {
                            arrayOf("%$trimmed%")
                        }
                    }

                    db.rawQuery(sql, args).use { cursor ->
                        while (cursor.moveToNext()) {
                            val scoreRaw = if (cursor.isNull(3)) null else cursor.getDoubleOrNull(3)
                            val scoreStr = scoreRaw?.let { String.format(java.util.Locale.US, "%.1f", it) }.orEmpty()
                            val rawSev = cursor.getString(2).orEmpty()
                            val finalSev = RiskScorer.normalizeSeverity(rawSev, scoreRaw)
                            hits.add(
                                NvdSearchHit(
                                    cveId = cursor.getString(0).orEmpty(),
                                    description = cursor.getString(1).orEmpty(),
                                    severity = finalSev,
                                    score = scoreStr,
                                    published = cursor.getString(4).orEmpty(),
                                    vector = cursor.getString(5).orEmpty()
                                )
                            )
                        }
                    }
                    Result.success(hits)
                } catch (e: Exception) {
                    Result.failure(e)
                }
            }
        }

    /**
     * Schema-adaptive lookup supporting BOTH:
     * 1) Normalized relational NVD schemas:
     *    range_table(vulnerability_id, product_id, [vendor_id], version_start_including, ...)
     *    JOIN vulnerabilities(id, cve_id, severity, cvss_score, cvss_vector, description)
     *    JOIN products(id, name/product, vendor_id)
     *    LEFT JOIN vendors(id, name/vendor)
     *    LEFT JOIN cvss_metrics(...) when CVSS is normalized in its own table.
     * 2) Flat schemas with cve_id, vendor, product directly in the range table.
     */
    suspend fun lookupAffectedRanges(
        vendor: String,
        product: String,
        limit: Int = 150
    ): Result<List<AffectedRangeRule>> = withContext(Dispatchers.IO) {
        val cleanProduct = product.trim().lowercase()
        val cleanVendor = vendor.trim().lowercase()
        if (cleanProduct.isEmpty()) return@withContext Result.success(emptyList())

        val db = ensureHealthyDatabase()
            ?: return@withContext Result.failure(IllegalStateException("قاعدة NVD غير مربوطة أو انتهت صلاحية SAF."))

        val safeLimit = limit.coerceIn(1, 500)

        sessionMutex.withLock {
            val tables = _state.value.tables
            val rangeTable = findRangeTable(tables)
                ?: return@withContext Result.failure(
                    IllegalStateException("لم يتم العثور على جدول نطاقات التأثر (nvd_affected_ranges أو nvd_cpe_matches).")
                )

            val rCols = rangeTable.columns.map { it.lowercase() }
            val vulnTable = tables.firstOrNull { it.name.equals("vulnerabilities", true) || it.name.equals("cves", true) }
            val prodTable = tables.firstOrNull { it.name.equals("products", true) }
            val vendTable = tables.firstOrNull { it.name.equals("vendors", true) }
            val cvssJoin = detectCvssTable(tables)

            val directCveCol = pickColumn(rCols, listOf("cve_id", "cve"))
            val directProductCol = pickColumn(rCols, listOf("product", "product_name", "cpe_product"))
            val directVendorCol = pickColumn(rCols, listOf("vendor", "vendor_name", "cpe_vendor"))

            val fkVulnCol = pickColumn(rCols, listOf("vulnerability_id", "vuln_id", "cve_fk"))
            val fkProdCol = pickColumn(rCols, listOf("product_id", "prod_id"))
            val fkVendCol = pickColumn(rCols, listOf("vendor_id", "vend_id"))

            val exactCol = pickColumn(rCols, listOf("version", "exact_version", "cpe_version"))
            val sIncCol = pickColumn(rCols, listOf("version_start_including", "start_including", "versionstartincluding"))
            val sExcCol = pickColumn(rCols, listOf("version_start_excluding", "start_excluding", "versionstartexcluding"))
            val eIncCol = pickColumn(rCols, listOf("version_end_including", "end_including", "versionendincluding"))
            val eExcCol = pickColumn(rCols, listOf("version_end_excluding", "end_excluding", "versionendexcluding"))

            val joins = mutableListOf<String>()
            val cveExpr: String
            val productExpr: String
            val vendorExpr: String
            var severityExpr = "'UNKNOWN'"
            var scoreExpr = "NULL"
            var vectorExpr = "''"
            var summaryExpr = "''"

            // Resolve CVE / Vulnerabilities join
            if (directCveCol != null) {
                cveExpr = "r.`$directCveCol`"
            } else if (fkVulnCol != null && vulnTable != null) {
                val vCols = vulnTable.columns.map { it.lowercase() }
                val vPk = pickColumn(vCols, listOf("id", "vulnerability_id", "vuln_id"))
                    ?: return@withContext Result.failure(IllegalStateException("لا يوجد مفتاح أساسي في جدول ${vulnTable.name}."))
                val vCve = pickColumn(vCols, listOf("cve_id", "cve", "id"))
                    ?: return@withContext Result.failure(IllegalStateException("لا يوجد عمود cve_id في جدول ${vulnTable.name}."))
                joins.add("INNER JOIN `${vulnTable.name}` v ON v.`$vPk` = r.`$fkVulnCol`")
                cveExpr = "v.`$vCve`"

                pickColumn(vCols, listOf("severity", "cvss_severity", "base_severity"))?.let { severityExpr = "v.`$it`" }
                pickColumn(vCols, listOf("cvss_score", "base_score", "score", "cvss_v3_score"))?.let { scoreExpr = "v.`$it`" }
                pickColumn(vCols, listOf("cvss_vector", "vector_string", "vector"))?.let { vectorExpr = "v.`$it`" }
                pickColumn(vCols, listOf("description", "summary", "desc_en", "title"))?.let { summaryExpr = "v.`$it`" }

                if (scoreExpr == "NULL" && cvssJoin != null) {
                    joins.add("LEFT JOIN `${cvssJoin.tableName}` cv ON cv.`${cvssJoin.fkCol}` = v.`$vPk`")
                    cvssJoin.scoreCol?.let { scoreExpr = "cv.`$it`" }
                    if (severityExpr == "'UNKNOWN'") cvssJoin.severityCol?.let { severityExpr = "cv.`$it`" }
                    if (vectorExpr == "''") cvssJoin.vectorCol?.let { vectorExpr = "cv.`$it`" }
                }
            } else {
                return@withContext Result.failure(
                    IllegalStateException("لم يُعثر على عمود cve_id أو علاقة vulnerability_id في جدول ${rangeTable.name}.")
                )
            }

            // If flat schema also had a vulnerabilities table with CVSS info, enrich via LEFT JOIN
            if (directCveCol != null && vulnTable != null && joins.isEmpty()) {
                val vCols = vulnTable.columns.map { it.lowercase() }
                val vCve = pickColumn(vCols, listOf("cve_id", "cve"))
                if (vCve != null) {
                    joins.add("LEFT JOIN `${vulnTable.name}` v ON v.`$vCve` = r.`$directCveCol`")
                    pickColumn(vCols, listOf("severity", "cvss_severity", "base_severity"))?.let { severityExpr = "v.`$it`" }
                    pickColumn(vCols, listOf("cvss_score", "base_score", "score", "cvss_v3_score"))?.let { scoreExpr = "v.`$it`" }
                    pickColumn(vCols, listOf("cvss_vector", "vector_string", "vector"))?.let { vectorExpr = "v.`$it`" }
                    pickColumn(vCols, listOf("description", "summary", "desc_en", "title"))?.let { summaryExpr = "v.`$it`" }
                }
            }

            // Resolve Product / Vendor joins
            if (directProductCol != null) {
                productExpr = "r.`$directProductCol`"
            } else if (fkProdCol != null && prodTable != null) {
                val pCols = prodTable.columns.map { it.lowercase() }
                val pPk = pickColumn(pCols, listOf("id", "product_id"))
                    ?: return@withContext Result.failure(IllegalStateException("لا يوجد مفتاح أساسي في جدول ${prodTable.name}."))
                val pName = pickColumn(pCols, listOf("name", "product", "product_name", "cpe_product"))
                    ?: return@withContext Result.failure(IllegalStateException("لا يوجد عمود اسم منتج في جدول ${prodTable.name}."))
                joins.add("INNER JOIN `${prodTable.name}` p ON p.`$pPk` = r.`$fkProdCol`")
                productExpr = "p.`$pName`"
            } else {
                return@withContext Result.failure(
                    IllegalStateException("لم يُعثر على عمود product أو علاقة product_id في جدول ${rangeTable.name}.")
                )
            }

            if (directVendorCol != null) {
                vendorExpr = "r.`$directVendorCol`"
            } else if (fkVendCol != null && vendTable != null) {
                val vdCols = vendTable.columns.map { it.lowercase() }
                val vdPk = pickColumn(vdCols, listOf("id", "vendor_id"))
                val vdName = pickColumn(vdCols, listOf("name", "vendor", "vendor_name", "cpe_vendor"))
                if (vdPk != null && vdName != null) {
                    joins.add("LEFT JOIN `${vendTable.name}` vd ON vd.`$vdPk` = r.`$fkVendCol`")
                    vendorExpr = "vd.`$vdName`"
                } else {
                    vendorExpr = "''"
                }
            } else if (fkProdCol != null && prodTable != null && vendTable != null) {
                val pCols = prodTable.columns.map { it.lowercase() }
                val pVendFk = pickColumn(pCols, listOf("vendor_id", "vend_id"))
                val vdCols = vendTable.columns.map { it.lowercase() }
                val vdPk = pickColumn(vdCols, listOf("id", "vendor_id"))
                val vdName = pickColumn(vdCols, listOf("name", "vendor", "vendor_name", "cpe_vendor"))
                if (pVendFk != null && vdPk != null && vdName != null) {
                    joins.add("LEFT JOIN `${vendTable.name}` vd ON vd.`$vdPk` = p.`$pVendFk`")
                    vendorExpr = "vd.`$vdName`"
                } else {
                    vendorExpr = "''"
                }
            } else {
                vendorExpr = "''"
            }

            val whereParts = mutableListOf("LOWER($productExpr) = ?")
            val args = mutableListOf(cleanProduct)
            if (vendorExpr != "''" && cleanVendor.isNotEmpty()) {
                whereParts.add("LOWER($vendorExpr) = ?")
                args.add(cleanVendor)
            }

            val sql = """
                SELECT
                    $cveExpr,
                    $vendorExpr,
                    $productExpr,
                    ${exactCol?.let { "r.`$it`" } ?: "''"},
                    ${sIncCol?.let { "r.`$it`" } ?: "''"},
                    ${sExcCol?.let { "r.`$it`" } ?: "''"},
                    ${eIncCol?.let { "r.`$it`" } ?: "''"},
                    ${eExcCol?.let { "r.`$it`" } ?: "''"},
                    $severityExpr,
                    $scoreExpr,
                    $vectorExpr,
                    $summaryExpr
                FROM `${rangeTable.name}` r
                ${joins.joinToString("\n")}
                WHERE ${whereParts.joinToString(" AND ")}
                LIMIT $safeLimit
            """.trimIndent()

            val rules = mutableListOf<AffectedRangeRule>()
            try {
                db.rawQuery(sql, args.toTypedArray()).use { cursor ->
                    while (cursor.moveToNext()) {
                        val cvss = if (cursor.isNull(9)) null else cursor.getDoubleOrNull(9)
                        val severity = RiskScorer.normalizeSeverity(cursor.getString(8).orEmpty(), cvss)
                        rules.add(
                            AffectedRangeRule(
                                cveId = cursor.getString(0).orEmpty(),
                                vendor = cursor.getString(1).orEmpty(),
                                product = cursor.getString(2).orEmpty(),
                                exactVersion = cursor.getString(3)?.takeIf { it.isNotBlank() && it != "*" && it != "-" },
                                versionStartIncluding = cursor.getString(4)?.takeIf { it.isNotBlank() },
                                versionStartExcluding = cursor.getString(5)?.takeIf { it.isNotBlank() },
                                versionEndIncluding = cursor.getString(6)?.takeIf { it.isNotBlank() },
                                versionEndExcluding = cursor.getString(7)?.takeIf { it.isNotBlank() },
                                severity = severity,
                                summary = cursor.getString(11).orEmpty(),
                                cvssScore = cvss,
                                cvssVector = cursor.getString(10).orEmpty()
                            )
                        )
                    }
                }
                Result.success(rules)
            } catch (e: Exception) {
                Result.failure(e)
            }
        }
    }

    fun close() {
        runCatching { activeSession?.close() }
        activeSession = null
    }

    private suspend fun ensureHealthyDatabase(): SQLiteDatabase? {
        val existing = sessionMutex.withLock {
            activeSession?.takeIf { it.isHealthy() }?.database
        }
        if (existing != null) return existing

        val uriStr = _state.value.uriString ?: prefs.getString(KEY_NVD_URI, null) ?: return null
        connectToUri(Uri.parse(uriStr), takePermission = false)
        return sessionMutex.withLock { activeSession?.takeIf { it.isHealthy() }?.database }
    }

    private fun closeSessionLocked() {
        activeSession?.close()
        activeSession = null
    }

    private fun inspectSchema(db: SQLiteDatabase): List<NvdTableInfo> {
        val tableMeta = mutableListOf<Pair<String, String>>()
        db.rawQuery(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            null
        ).use { cursor ->
            while (cursor.moveToNext()) {
                tableMeta.add(cursor.getString(0) to cursor.getString(1))
            }
        }
        return tableMeta.map { (tableName, createSql) ->
            val columns = mutableListOf<String>()
            runCatching {
                db.rawQuery("PRAGMA table_info(`$tableName`)", null).use { c ->
                    while (c.moveToNext()) {
                        columns.add(c.getString(1))
                    }
                }
            }
            var indexCount = 0
            runCatching {
                db.rawQuery("PRAGMA index_list(`$tableName`)", null).use { c ->
                    while (c.moveToNext()) indexCount++
                }
            }
            val isFts5 = createSql.contains("USING fts5", ignoreCase = true)
            NvdTableInfo(
                name = tableName,
                columns = columns,
                isExpectedCore = tableName.lowercase() in EXPECTED_CORE_TABLES,
                isFts5 = isFts5,
                indexCount = indexCount
            )
        }
    }

    private fun findRangeTable(tables: List<NvdTableInfo>): NvdTableInfo? {
        for (candidate in RANGE_TABLE_CANDIDATES) {
            val found = tables.firstOrNull { it.name.equals(candidate, ignoreCase = true) }
            if (found != null) return found
        }
        return tables.firstOrNull { t ->
            val cols = t.columns.map { it.lowercase() }
            ("version_end_excluding" in cols || "version_start_including" in cols) &&
                ("vulnerability_id" in cols || "cve_id" in cols)
        }
    }

    private fun detectCvssTable(tables: List<NvdTableInfo>): CvssJoinInfo? {
        for (candidate in CVSS_TABLE_CANDIDATES) {
            val table = tables.firstOrNull { it.name.equals(candidate, ignoreCase = true) } ?: continue
            val cols = table.columns.map { it.lowercase() }
            val fk = pickColumn(cols, listOf("vulnerability_id", "vuln_id", "cve_fk")) ?: continue
            val score = pickColumn(cols, listOf("base_score", "cvss_score", "score"))
            val sev = pickColumn(cols, listOf("base_severity", "severity", "cvss_severity"))
            val vec = pickColumn(cols, listOf("vector_string", "cvss_vector", "vector"))
            if (score != null || sev != null) {
                return CvssJoinInfo(
                    tableName = table.name,
                    fkCol = fk,
                    pkCol = "id",
                    scoreCol = score,
                    severityCol = sev,
                    vectorCol = vec
                )
            }
        }
        return null
    }

    private fun detectSchemaMode(tables: List<NvdTableInfo>, rangeTable: NvdTableInfo?): NvdSchemaMode {
        if (rangeTable == null) return NvdSchemaMode.UNKNOWN
        val cols = rangeTable.columns.map { it.lowercase() }
        val hasRelational = ("vulnerability_id" in cols || "vuln_id" in cols) &&
            ("product_id" in cols || "prod_id" in cols)
        val hasFlat = "cve_id" in cols && ("product" in cols || "product_name" in cols)
        return when {
            hasRelational && hasFlat -> NvdSchemaMode.HYBRID
            hasRelational -> NvdSchemaMode.RELATIONAL
            hasFlat -> NvdSchemaMode.FLAT
            else -> NvdSchemaMode.UNKNOWN
        }
    }

    private fun sanitizeFtsQuery(raw: String): String {
        val tokens = raw.trim()
            .replace(Regex("[^a-zA-Z0-9._\\- ]"), " ")
            .split(Regex("\\s+"))
            .filter { it.isNotBlank() }
        return if (tokens.isEmpty()) "\"$raw\"" else tokens.joinToString(" ") { "\"$it\"*" }
    }

    private fun android.database.Cursor.getDoubleOrNull(index: Int): Double? {
        return try {
            val s = getString(index) ?: return null
            s.toDoubleOrNull()
        } catch (_: Exception) {
            null
        }
    }

    private fun safeQuickCount(db: SQLiteDatabase, tableName: String): Long? {
        runCatching {
            db.rawQuery("SELECT MAX(rowid) FROM `$tableName`", null).use { c ->
                if (c.moveToFirst() && !c.isNull(0)) return c.getLong(0)
            }
        }
        return null
    }

    private fun pickColumn(available: List<String>, candidates: List<String>): String? =
        candidates.firstOrNull { it in available }

    private fun queryMetadata(uri: Uri): Pair<String?, Long> {
        return try {
            context.contentResolver.query(
                uri,
                arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
                null,
                null,
                null
            )?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    val name = if (nameIdx >= 0 && !cursor.isNull(nameIdx)) cursor.getString(nameIdx) else null
                    val size = if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) cursor.getLong(sizeIdx) else -1L
                    Pair(name, size)
                } else {
                    Pair(null, -1L)
                }
            } ?: Pair(null, -1L)
        } catch (_: Exception) {
            Pair(null, -1L)
        }
    }
}

fun formatBytes(bytes: Long): String {
    if (bytes <= 0L) return "غير معروف"
    val kb = 1024.0
    val mb = kb * 1024.0
    val gb = mb * 1024.0
    return when {
        bytes >= gb -> String.format(java.util.Locale.US, "%.2f GB", bytes / gb)
        bytes >= mb -> String.format(java.util.Locale.US, "%.1f MB", bytes / mb)
        bytes >= kb -> String.format(java.util.Locale.US, "%.1f KB", bytes / kb)
        else -> "$bytes B"
    }
}
