package com.example.domain.network

data class PassiveOsHint(
    val inferredFamily: String,
    val confidence: Int,
    val signals: List<String>,
    val limitationNote: String
)

/**
 * Conservative, strictly passive OS/platform hinting derived solely from already-collected
 * service banners, HTTP response headers, and open-port profiles.
 *
 * Intentionally does NOT fabricate IP TTL or TCP window signatures because standard
 * non-root Android Java sockets do not expose raw IP/TCP headers.
 */
object PassiveOsHintEngine {

    const val ANDROID_TTL_LIMITATION_NOTE =
        "تقدير محافظ يعتمد على اللافتات (Banners) وترويسات HTTP فقط؛ لا يتيح Android بدون root قراءة TTL الخام أو بصمات نافذة TCP."

    fun infer(
        portScan: PortScanResult?,
        webResult: WebFingerprintResult?
    ): PassiveOsHint? {
        if (portScan == null && webResult == null) return null

        val scores = mutableMapOf(
            "Linux / Unix-like" to 0,
            "Windows Server" to 0,
            "Network Appliance / Embedded" to 0
        )
        val signalsByFamily = mutableMapOf<String, MutableList<String>>(
            "Linux / Unix-like" to mutableListOf(),
            "Windows Server" to mutableListOf(),
            "Network Appliance / Embedded" to mutableListOf()
        )

        fun addSignal(family: String, points: Int, label: String) {
            scores[family] = (scores[family] ?: 0) + points
            signalsByFamily[family]?.add(label)
        }

        // 1. Analyze TCP banners and open port profile
        val openPorts = portScan?.openFindings.orEmpty()
        openPorts.forEach { pf ->
            val b = pf.banner.lowercase()
            when {
                "ubuntu" in b -> addSignal("Linux / Unix-like", 35, "لافتة TCP/${pf.port} تتضمن Ubuntu")
                "debian" in b -> addSignal("Linux / Unix-like", 35, "لافتة TCP/${pf.port} تتضمن Debian")
                "centos" in b || "red hat" in b || "el7" in b || "el8" in b || "el9" in b ->
                    addSignal("Linux / Unix-like", 32, "لافتة TCP/${pf.port} تشير إلى RHEL/CentOS")
                "alpine" in b -> addSignal("Linux / Unix-like", 30, "لافتة TCP/${pf.port} تتضمن Alpine Linux")
                "freebsd" in b || "openbsd" in b -> addSignal("Linux / Unix-like", 32, "لافتة TCP/${pf.port} تشير إلى BSD")
                "openssh" in b -> addSignal("Linux / Unix-like", 18, "خدمة OpenSSH على TCP/${pf.port}")
                "dropbear" in b -> addSignal("Network Appliance / Embedded", 30, "خادم Dropbear SSH على TCP/${pf.port} (جهاز مدمج/راوتر)")
                "routeros" in b || "mikrotik" in b -> addSignal("Network Appliance / Embedded", 40, "لافتة MikroTik/RouterOS على TCP/${pf.port}")
                "openwrt" in b -> addSignal("Network Appliance / Embedded", 38, "لافتة OpenWrt على TCP/${pf.port}")
                "win32" in b || "windows" in b || "microsoft" in b ->
                    addSignal("Windows Server", 38, "لافتة TCP/${pf.port} تشير إلى Windows")
            }
        }

        val portNums = openPorts.map { it.port }.toSet()
        if (3389 in portNums) addSignal("Windows Server", 25, "منفذ RDP (3389) مفتوح")
        if (445 in portNums && 135 in portNums) addSignal("Windows Server", 18, "منافذ SMB/RPC (445/135) مفتوحة")
        if (22 in portNums && 3389 !in portNums) addSignal("Linux / Unix-like", 10, "منفذ SSH (22) مفتوح")

        // 2. Analyze HTTP headers
        if (webResult != null && webResult.error == null) {
            val srv = webResult.serverHeader.lowercase()
            val pwr = webResult.poweredByHeader.lowercase()
            when {
                "microsoft-iis" in srv || srv.startsWith("iis/") ->
                    addSignal("Windows Server", 42, "ترويسة Server: ${webResult.serverHeader}")
                "asp.net" in pwr ->
                    addSignal("Windows Server", 34, "ترويسة X-Powered-By: ${webResult.poweredByHeader}")
                "ubuntu" in srv ->
                    addSignal("Linux / Unix-like", 34, "ترويسة Server تشير إلى Ubuntu")
                "debian" in srv ->
                    addSignal("Linux / Unix-like", 34, "ترويسة Server تشير إلى Debian")
                "centos" in srv || "fedora" in srv ->
                    addSignal("Linux / Unix-like", 30, "ترويسة Server تشير إلى توزيع Linux")
                "nginx" in srv || "apache" in srv || "caddy" in srv || "litespeed" in srv ->
                    addSignal("Linux / Unix-like", 10, "خادم ويب شائع على بيئات Linux (${webResult.serverHeader.substringBefore(' ')})")
            }
            if (webResult.behindCdnProvider.isNotBlank()) {
                return PassiveOsHint(
                    inferredFamily = "خلف CDN/WAF (${webResult.behindCdnProvider})",
                    confidence = 30,
                    signals = listOf("ترويسات HTTP تعود لطبقة الحافة (${webResult.behindCdnProvider}) ولا تكشف نظام الخادم الأصلي."),
                    limitationNote = ANDROID_TTL_LIMITATION_NOTE
                )
            }
        }

        val best = scores.maxByOrNull { it.value } ?: return null
        if (best.value <= 0) {
            return PassiveOsHint(
                inferredFamily = "غير محدد من البيانات السلبية",
                confidence = 15,
                signals = listOf("لا تتضمن اللافتات أو ترويسات HTTP مؤشرات كافية لترجيح نظام التشغيل."),
                limitationNote = ANDROID_TTL_LIMITATION_NOTE
            )
        }

        val signals = signalsByFamily[best.key].orEmpty().distinct()
        // Intentionally cap confidence at 80% because passive banner/header hints can be spoofed or proxied.
        val conservativeConfidence = (20 + best.value).coerceIn(20, 80)

        return PassiveOsHint(
            inferredFamily = best.key,
            confidence = conservativeConfidence,
            signals = signals,
            limitationNote = ANDROID_TTL_LIMITATION_NOTE
        )
    }
}
