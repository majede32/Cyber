package com.example.domain.network

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL

data class RedirectHop(
    val url: String,
    val statusCode: Int,
    val location: String
)

data class RedirectAuditResult(
    val hops: List<RedirectHop> = emptyList(),
    val finalUrl: String = "",
    val hasHttpsDowngrade: Boolean = false,
    val hasCrossOriginRedirect: Boolean = false,
    val tooManyRedirects: Boolean = false
)

/**
 * Pure-Kotlin HTTP redirect chain inspector (max 5 hops, strict timeouts).
 * Detects HTTPS -> HTTP downgrades and cross-origin redirects without following infinite loops.
 */
object RedirectAnalyzer {

    suspend fun trace(startUrl: String, maxHops: Int = 5, timeoutMs: Int = 3500): RedirectAuditResult =
        withContext(Dispatchers.IO) {
            val hops = mutableListOf<RedirectHop>()
            var currentUrl = startUrl.trim()
            val startHost = runCatching { URL(currentUrl).host.lowercase() }.getOrDefault("")
            var downgrade = false
            var crossOrigin = false
            var tooMany = false

            for (i in 0 until maxHops) {
                val parsed = runCatching { URL(currentUrl) }.getOrNull() ?: break
                var conn: HttpURLConnection? = null
                val nextLocation: String?
                val status: Int
                try {
                    conn = (parsed.openConnection() as HttpURLConnection).apply {
                        requestMethod = "HEAD"
                        instanceFollowRedirects = false
                        connectTimeout = timeoutMs
                        readTimeout = timeoutMs
                        setRequestProperty("User-Agent", "CYBER-LAB-RedirectAudit/1.0")
                    }
                    status = conn.responseCode
                    nextLocation = conn.getHeaderField("Location")?.trim()
                } catch (_: Exception) {
                    break
                } finally {
                    conn?.disconnect()
                }

                if (status in listOf(301, 302, 303, 307, 308) && !nextLocation.isNullOrBlank()) {
                    val resolvedNext = runCatching { URL(parsed, nextLocation).toString() }.getOrDefault(nextLocation)
                    hops.add(RedirectHop(currentUrl, status, resolvedNext))
                    if (currentUrl.startsWith("https://", true) && resolvedNext.startsWith("http://", true)) {
                        downgrade = true
                    }
                    val nextHost = runCatching { URL(resolvedNext).host.lowercase() }.getOrDefault("")
                    if (startHost.isNotBlank() && nextHost.isNotBlank() && startHost != nextHost) {
                        crossOrigin = true
                    }
                    currentUrl = resolvedNext
                    if (i == maxHops - 1) tooMany = true
                } else {
                    hops.add(RedirectHop(currentUrl, status, ""))
                    break
                }
            }

            RedirectAuditResult(
                hops = hops,
                finalUrl = currentUrl,
                hasHttpsDowngrade = downgrade,
                hasCrossOriginRedirect = crossOrigin,
                tooManyRedirects = tooMany
            )
        }

    /** Pure-Kotlin evaluation helper for unit testing downgrade & cross-origin rules. */
    internal fun evaluateHops(hops: List<RedirectHop>): RedirectAuditResult {
        val startHost = hops.firstOrNull()?.let { runCatching { URL(it.url).host.lowercase() }.getOrNull() }.orEmpty()
        var downgrade = false
        var crossOrigin = false
        hops.forEach { hop ->
            if (hop.location.isNotBlank()) {
                if (hop.url.startsWith("https://", true) && hop.location.startsWith("http://", true)) {
                    downgrade = true
                }
                val nextHost = runCatching { URL(hop.location).host.lowercase() }.getOrNull().orEmpty()
                if (startHost.isNotBlank() && nextHost.isNotBlank() && startHost != nextHost) {
                    crossOrigin = true
                }
            }
        }
        return RedirectAuditResult(
            hops = hops,
            finalUrl = hops.lastOrNull()?.let { it.location.ifBlank { it.url } }.orEmpty(),
            hasHttpsDowngrade = downgrade,
            hasCrossOriginRedirect = crossOrigin
        )
    }
}
