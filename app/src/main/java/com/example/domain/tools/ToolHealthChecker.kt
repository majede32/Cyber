package com.example.domain.tools

import javax.net.ssl.SSLContext

data class EngineHealthStatus(
    val id: String,
    val name: String,
    val version: String,
    val available: Boolean,
    val detail: String
)

/**
 * Reports real runtime availability of the built-in native Kotlin defensive analyzers.
 * Does NOT fake external ARM64 binaries (Nmap/Nikto/WhatWeb/Gobuster).
 */
object ToolHealthChecker {

    fun checkAll(isNetworkConnected: Boolean): List<EngineHealthStatus> {
        val tlsSupported = runCatching {
            val ctx = SSLContext.getInstance("TLS")
            ctx.init(null, null, null)
            ctx.supportedSSLParameters.protocols.isNotEmpty()
        }.getOrDefault(false)

        return listOf(
            EngineHealthStatus(
                id = "tcp_scanner",
                name = "TCP Port & Banner Scanner",
                version = "Kotlin Native 1.4",
                available = isNetworkConnected,
                detail = if (isNetworkConnected) "IPv4 + IPv6 + تلميحات نظام سلبية (بدون TTL خام بدون Root)" else "يتطلب اتصال شبكة"
            ),
            EngineHealthStatus(
                id = "host_discovery",
                name = "LAN Host Discovery & Mapper",
                version = "Kotlin Native 1.1",
                available = isNetworkConnected,
                detail = "اكتشاف شبكات RFC1918 الخاصة (/24) + بحث MAC/OUI محلي"
            ),
            EngineHealthStatus(
                id = "udp_scanner",
                name = "UDP Multi-Port Scanner",
                version = "Kotlin Native 1.2",
                available = isNetworkConnected,
                detail = "بروتوكولات: DNS/53 · NTP/123 · SSDP/1900 · STUN/3478 · mDNS/5353"
            ),
            EngineHealthStatus(
                id = "web_security",
                name = "Web Fingerprint & HTTP Audit",
                version = "Kotlin Native 1.3",
                available = isNetworkConnected,
                detail = "Headers · Smart CORS · Cookies · OPTIONS · Redirects · 20 HEAD"
            ),
            EngineHealthStatus(
                id = "tls_analyzer",
                name = "TLS/SSL Security Analyzer",
                version = "Kotlin Native 1.2",
                available = isNetworkConnected && tlsSupported,
                detail = if (tlsSupported) "SSLSocket + SAN/CN + Self-Signed" else "TLS غير مدعوم على النظام"
            ),
            EngineHealthStatus(
                id = "dns_analyzer",
                name = "DNS & Domain Analyzer",
                version = "Kotlin Native 1.4",
                available = isNetworkConnected,
                detail = "IPv4/IPv6 + DoH (SPF/DKIM/DMARC/CAA + DNSSEC AD/DNSKEY/DS)"
            ),
            EngineHealthStatus(
                id = "risk_engine",
                name = "Evidence & Risk Intelligence",
                version = "Kotlin Native 2.1",
                available = true,
                detail = "يعمل محلياً دون اتصال (تصنيف مؤكّد/مؤشر/معلومة + الثقة)"
            ),
            EngineHealthStatus(
                id = "audit_scheduler",
                name = "Scheduled Background Audits",
                version = "WorkManager 1.1",
                available = true,
                detail = "تدقيق دوري خفيف (Wi-Fi/بطارية + Backoff أسي)"
            )
        )
    }
}
