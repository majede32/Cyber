package com.example.domain.nvd

import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteException
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.system.Os
import android.system.OsConstants
import com.example.domain.cve.AffectedRangeRule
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

data class NvdTableInfo(
    val name: String,
    val columns: List<String>,
    val isExpectedCore: Boolean
)

data class NvdSearchHit(
    val cveId: String,
    val description: String,
    val severity: String,
    val score: String,
    val published: String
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
    val errorCode: String? = null,
    val errorMessage: String? = null,
    val lastCheckedAt: Long? = null,
    val diagnosticLog: List<String> = emptyList()
)

private class ActiveSqliteSession(
    val pfd: ParcelFileDescriptor,
    val database: SQLiteDatabase,
    val fdPath: String
) : Closeable {
    override fun close() {
        runCatching { database.close() }
        runCatching { pfd.close() }
    }
}

/**
 * Copy-free, strictly read-only Android SAF SQLite bridge for large NVD databases (e.g. 14GB cve_full_2026.db).
 * Avoids naive Path.resolve() / is_file() checks on /proc/self/fd/N by retaining ParcelFileDescriptor
 * safely across queries and validating the SQLite header directly via Os.pread.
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

                // Read 16-byte SQLite header without disturbing the FD offset
                val headerBytes = ByteArray(SQLITE_MAGIC.size)
                val bytesRead = Os.pread(pfd.fileDescriptor, headerBytes, 0, SQLITE_MAGIC.size, 0L)
                val headerOk = bytesRead == SQLITE_MAGIC.size && headerBytes.contentEquals(SQLITE_MAGIC)
                if (!headerOk) {
                    throw IllegalArgumentException("ترويسة الملف لا تطابق SQLite format 3 (تأكد من اختيار ملف .db صحيح).")
                }
                log.add("تم التحقق من ترويسة SQLite format 3 عبر Os.pread دون نسخ.")

                // Open read-only directly against /proc/self/fd/N with WAL disabled & no localized collators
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
                log.add("الجداول المكتشفة: ${tables.size} جدول (المفقودة من النواة: ${missing.size}).")

                val vulnCount = if ("vulnerabilities" in tableNamesLower) {
                    safeQuickCount(db, "vulnerabilities")
                } else null
                if (vulnCount != null) {
                    log.add("تقدير/عدد صفوف جدول vulnerabilities: $vulnCount")
                }

                activeSession = ActiveSqliteSession(pfd = pfd, database = db, fdPath = fdPath)
                prefs.edit().putString(KEY_NVD_URI, uri.toString()).apply()

                _state.value = NvdConnectionState(
                    status = if (missing.isEmpty()) NvdConnectionStatus.READY else NvdConnectionStatus.SCHEMA_PARTIAL,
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

    suspend fun searchVulnerabilities(query: String, limit: Int = 40): Result<List<NvdSearchHit>> =
        withContext(Dispatchers.IO) {
            val trimmed = query.trim()
            if (trimmed.isEmpty()) return@withContext Result.success(emptyList())

            sessionMutex.withLock {
                val session = activeSession
                    ?: return@withContext Result.failure(IllegalStateException("قاعدة NVD غير مربوطة حالياً."))
                val db = session.database
                val vulnTable = _state.value.tables.firstOrNull { it.name.equals("vulnerabilities", true) }
                    ?: return@withContext Result.failure(IllegalStateException("جدول vulnerabilities غير موجود في هذه القاعدة."))

                val cols = vulnTable.columns.map { it.lowercase() }
                val idCol = pickColumn(cols, listOf("cve_id", "id", "cve"))
                    ?: return@withContext Result.failure(IllegalStateException("لم يتم العثور على عمود معرّف CVE."))
                val descCol = pickColumn(cols, listOf("description", "summary", "desc_en", "title"))
                val sevCol = pickColumn(cols, listOf("severity", "cvss_severity", "base_severity"))
                val scoreCol = pickColumn(cols, listOf("cvss_score", "base_score", "score"))
                val pubCol = pickColumn(cols, listOf("published", "published_date", "created_at"))

                val selectParts = listOf(
                    idCol,
                    descCol ?: "''",
                    sevCol ?: "'UNKNOWN'",
                    scoreCol ?: "''",
                    pubCol ?: "''"
                )

                val whereClause = if (descCol != null) {
                    "$idCol LIKE ? OR $descCol LIKE ?"
                } else {
                    "$idCol LIKE ?"
                }
                val args = if (descCol != null) {
                    arrayOf("%$trimmed%", "%$trimmed%")
                } else {
                    arrayOf("%$trimmed%")
                }

                val hits = mutableListOf<NvdSearchHit>()
                try {
                    db.rawQuery(
                        "SELECT ${selectParts.joinToString(", ")} FROM ${vulnTable.name} WHERE $whereClause LIMIT $limit",
                        args
                    ).use { cursor ->
                        while (cursor.moveToNext()) {
                            hits.add(
                                NvdSearchHit(
                                    cveId = cursor.getString(0).orEmpty(),
                                    description = cursor.getString(1).orEmpty(),
                                    severity = cursor.getString(2).orEmpty().ifBlank { "UNKNOWN" },
                                    score = cursor.getString(3).orEmpty(),
                                    published = cursor.getString(4).orEmpty()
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

    suspend fun lookupAffectedRanges(
        vendor: String,
        product: String,
        limit: Int = 25
    ): Result<List<AffectedRangeRule>> = withContext(Dispatchers.IO) {
        val cleanProduct = product.trim().lowercase()
        val cleanVendor = vendor.trim().lowercase()
        if (cleanProduct.isEmpty()) return@withContext Result.success(emptyList())

        sessionMutex.withLock {
            val session = activeSession
                ?: return@withContext Result.failure(IllegalStateException("قاعدة NVD غير مربوطة حالياً."))
            val db = session.database
            val rangeTable = _state.value.tables.firstOrNull {
                it.name.equals("nvd_affected_ranges", true) || it.name.equals("nvd_cpe_matches", true)
            } ?: return@withContext Result.failure(
                IllegalStateException("جدول nvd_affected_ranges أو nvd_cpe_matches غير موجود في القاعدة.")
            )

            val cols = rangeTable.columns.map { it.lowercase() }
            val cveCol = pickColumn(cols, listOf("cve_id", "cve", "vuln_id"))
                ?: return@withContext Result.failure(IllegalStateException("عمود cve_id غير موجود في ${rangeTable.name}."))
            val productCol = pickColumn(cols, listOf("product", "product_name", "cpe_product"))
                ?: return@withContext Result.failure(IllegalStateException("عمود product غير موجود في ${rangeTable.name}."))
            val vendorCol = pickColumn(cols, listOf("vendor", "vendor_name", "cpe_vendor"))
            val exactCol = pickColumn(cols, listOf("version", "exact_version"))
            val sIncCol = pickColumn(cols, listOf("version_start_including", "start_including", "versionstartincluding"))
            val sExcCol = pickColumn(cols, listOf("version_start_excluding", "start_excluding", "versionstartexcluding"))
            val eIncCol = pickColumn(cols, listOf("version_end_including", "end_including", "versionendincluding"))
            val eExcCol = pickColumn(cols, listOf("version_end_excluding", "end_excluding", "versionendexcluding"))

            val selectCols = listOf(
                cveCol,
                vendorCol ?: "''",
                productCol,
                exactCol ?: "''",
                sIncCol ?: "''",
                sExcCol ?: "''",
                eIncCol ?: "''",
                eExcCol ?: "''"
            )

            val whereBuilder = StringBuilder("LOWER($productCol) = ?")
            val args = mutableListOf(cleanProduct)
            if (vendorCol != null && cleanVendor.isNotEmpty()) {
                whereBuilder.append(" AND LOWER($vendorCol) = ?")
                args.add(cleanVendor)
            }

            val rules = mutableListOf<AffectedRangeRule>()
            try {
                db.rawQuery(
                    "SELECT ${selectCols.joinToString(", ")} FROM ${rangeTable.name} WHERE $whereBuilder LIMIT $limit",
                    args.toTypedArray()
                ).use { cursor ->
                    while (cursor.moveToNext()) {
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
                                severity = "UNKNOWN"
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

    private fun closeSessionLocked() {
        activeSession?.close()
        activeSession = null
    }

    private fun inspectSchema(db: SQLiteDatabase): List<NvdTableInfo> {
        val names = mutableListOf<String>()
        db.rawQuery(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            null
        ).use { cursor ->
            while (cursor.moveToNext()) {
                names.add(cursor.getString(0))
            }
        }
        return names.map { tableName ->
            val columns = mutableListOf<String>()
            runCatching {
                db.rawQuery("PRAGMA table_info(`$tableName`)", null).use { c ->
                    while (c.moveToNext()) {
                        columns.add(c.getString(1))
                    }
                }
            }
            NvdTableInfo(
                name = tableName,
                columns = columns,
                isExpectedCore = tableName.lowercase() in EXPECTED_CORE_TABLES
            )
        }
    }

    private fun safeQuickCount(db: SQLiteDatabase, tableName: String): Long? {
        // Avoid full table scan on 14GB DB if sqlite_stat1 or MAX(rowid) is faster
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
