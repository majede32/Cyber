package com.example.domain.scheduler

import android.content.Context
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.example.domain.network.AuthorizedSecurityScanner
import com.example.domain.network.DnsAnalyzer
import com.example.domain.network.TlsAnalyzer
import java.util.concurrent.TimeUnit

data class AuditScheduleConfig(
    val enabled: Boolean = false,
    val target: String = "",
    val intervalHours: Long = 24L,
    val unmeteredOnly: Boolean = true
)

data class ScheduledAuditRecord(
    val timestamp: Long,
    val target: String,
    val ok: Boolean,
    val summary: String
)

/**
 * Lightweight Jetpack WorkManager scheduler for periodic defensive checks on a single
 * explicitly authorized target (TLS expiry + HTTP security headers + local DNS).
 * Deliberately does NOT perform port scanning in the background to protect battery & network policy.
 */
object AuditScheduler {
    private const val PREFS_NAME = "cyber_lab_scheduler"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_TARGET = "target"
    private const val KEY_INTERVAL = "interval_hours"
    private const val KEY_UNMETERED = "unmetered_only"
    private const val KEY_HISTORY = "history_lines"
    private const val WORK_NAME = "cyber_lab_periodic_audit"
    private const val MAX_HISTORY = 15

    fun loadConfig(context: Context): AuditScheduleConfig {
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return AuditScheduleConfig(
            enabled = sp.getBoolean(KEY_ENABLED, false),
            target = sp.getString(KEY_TARGET, "").orEmpty(),
            intervalHours = sp.getLong(KEY_INTERVAL, 24L),
            unmeteredOnly = sp.getBoolean(KEY_UNMETERED, true)
        )
    }

    fun schedule(
        context: Context,
        target: String,
        intervalHours: Long = 24L,
        unmeteredOnly: Boolean = true
    ): AuditScheduleConfig {
        val cleanHost = AuthorizedSecurityScanner.sanitizeHost(target)
        val validInterval = if (intervalHours >= 168L) 168L else 24L
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        sp.edit()
            .putBoolean(KEY_ENABLED, true)
            .putString(KEY_TARGET, cleanHost)
            .putLong(KEY_INTERVAL, validInterval)
            .putBoolean(KEY_UNMETERED, unmeteredOnly)
            .apply()

        val constraints = Constraints.Builder()
            .setRequiredNetworkType(if (unmeteredOnly) NetworkType.UNMETERED else NetworkType.CONNECTED)
            .setRequiresBatteryNotLow(true)
            .build()

        val request = PeriodicWorkRequestBuilder<ScheduledAuditWorker>(validInterval, TimeUnit.HOURS)
            .setConstraints(constraints)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.MINUTES)
            .build()

        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request
        )
        return AuditScheduleConfig(
            enabled = true,
            target = cleanHost,
            intervalHours = validInterval,
            unmeteredOnly = unmeteredOnly
        )
    }

    fun cancel(context: Context): AuditScheduleConfig {
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val target = sp.getString(KEY_TARGET, "").orEmpty()
        val interval = sp.getLong(KEY_INTERVAL, 24L)
        val unmetered = sp.getBoolean(KEY_UNMETERED, true)
        sp.edit().putBoolean(KEY_ENABLED, false).apply()
        WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        return AuditScheduleConfig(enabled = false, target = target, intervalHours = interval, unmeteredOnly = unmetered)
    }

    fun appendHistory(context: Context, record: ScheduledAuditRecord) {
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val current = loadHistory(context).toMutableList()
        current.add(0, record)
        val serialized = serializeHistory(current.take(MAX_HISTORY))
        sp.edit().putString(KEY_HISTORY, serialized).apply()
    }

    fun loadHistory(context: Context): List<ScheduledAuditRecord> {
        val sp = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return parseHistory(sp.getString(KEY_HISTORY, "").orEmpty())
    }

    fun clearHistory(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            .edit()
            .remove(KEY_HISTORY)
            .apply()
    }

    /** Pure-Kotlin delimiter-escaped serializer (avoids org.json stubs in JVM unit tests). */
    internal fun serializeHistory(records: List<ScheduledAuditRecord>): String =
        records.joinToString("\n") { r ->
            val safeTarget = r.target.replace("|", "/").replace("\n", " ")
            val safeSummary = r.summary.replace("|", "/").replace("\n", " ")
            "${r.timestamp}|$safeTarget|${if (r.ok) "1" else "0"}|$safeSummary"
        }

    internal fun parseHistory(raw: String): List<ScheduledAuditRecord> {
        if (raw.isBlank()) return emptyList()
        return raw.lineSequence().mapNotNull { line ->
            val parts = line.split('|', limit = 4)
            if (parts.size < 4) return@mapNotNull null
            val ts = parts[0].toLongOrNull() ?: return@mapNotNull null
            ScheduledAuditRecord(
                timestamp = ts,
                target = parts[1],
                ok = parts[2] == "1",
                summary = parts[3]
            )
        }.toList()
    }
}

class ScheduledAuditWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val config = AuditScheduler.loadConfig(applicationContext)
        if (!config.enabled || config.target.isBlank()) return Result.success()

        val host = AuthorizedSecurityScanner.sanitizeHost(config.target)
        val dns = DnsAnalyzer.analyze(host, timeoutMs = 3000, useExternalDoh = false)
        val tls = TlsAnalyzer.analyze(host, timeoutMs = 3500)
        val web = AuthorizedSecurityScanner.fingerprintWeb("https://$host", timeoutMs = 4000)

        val tlsPart = if (tls.error == null) {
            "TLS ${tls.protocol} (${tls.daysRemaining}d)"
        } else {
            "TLS تعذر"
        }
        val hdrPart = if (web.error == null) {
            val missing = web.securityHeaders.count { !it.present }
            "HTTP ${web.statusCode} · رؤوس ناقصة: $missing"
        } else {
            "Web تعذر"
        }
        val dnsPart = if (dns.error == null) "A:${dns.aRecords.size}" else "DNS تعذر"
        val isOk = web.error == null || tls.error == null
        if (!isOk && runAttemptCount < 1) {
            return Result.retry()
        }

        AuditScheduler.appendHistory(
            applicationContext,
            ScheduledAuditRecord(
                timestamp = System.currentTimeMillis(),
                target = host,
                ok = isOk,
                summary = "$tlsPart · $hdrPart · $dnsPart"
            )
        )
        return Result.success()
    }
}
