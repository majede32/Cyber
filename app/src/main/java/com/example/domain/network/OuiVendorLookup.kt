package com.example.domain.network

/**
 * Offline pure-Kotlin IEEE OUI (MAC prefix) vendor lookup helper for common home/lab hardware.
 * Note: Modern Android (11+) restricts non-root apps from reading ARP/MAC tables automatically,
 * so this helper works strictly on user-provided MAC addresses (e.g., from a router admin screen).
 */
object OuiVendorLookup {

    private val OUI_PREFIX_MAP = mapOf(
        "00:0C:29" to "VMware",
        "00:50:56" to "VMware",
        "08:00:27" to "Oracle VirtualBox",
        "52:54:00" to "QEMU / KVM",
        "B8:27:EB" to "Raspberry Pi Foundation",
        "DC:A6:32" to "Raspberry Pi Trading",
        "E4:5F:01" to "Raspberry Pi Trading",
        "28:CD:C1" to "Raspberry Pi Trading",
        "F0:9F:C2" to "Ubiquiti Networks",
        "24:5A:4C" to "Ubiquiti Networks",
        "78:8A:20" to "Ubiquiti Networks",
        "50:C7:BF" to "TP-Link",
        "E8:DE:27" to "TP-Link",
        "C0:4A:00" to "TP-Link",
        "14:CC:20" to "TP-Link",
        "00:1A:2B" to "Cisco / Ayecom",
        "00:1B:21" to "Intel Corporation",
        "A4:C3:F0" to "Intel Corporation",
        "3C:22:FB" to "Apple",
        "AC:DE:48" to "Apple",
        "F4:5C:89" to "Apple",
        "00:17:F2" to "Apple",
        "24:6F:28" to "Espressif (ESP32/IoT)",
        "30:AE:A4" to "Espressif (ESP32/IoT)",
        "D8:A0:1D" to "Espressif (ESP32/IoT)",
        "00:11:32" to "Synology NAS",
        "00:08:9B" to "QNAP Systems",
        "44:D9:E7" to "Ubiquiti Networks",
        "00:1D:7E" to "Cisco-Linksys",
        "D4:CA:6D" to "MikroTik RouterBOARD",
        "CC:2D:E0" to "MikroTik RouterBOARD",
        "48:8F:5A" to "MikroTik RouterBOARD",
        "00:18:0A" to "Cisco Meraki",
        "70:8B:CD" to "ASUSTek Computer",
        "2C:FD:A1" to "ASUSTek Computer",
        "10:C3:7B" to "ASUSTek Computer",
        "FC:EC:DA" to "Ubiquiti Networks"
    )

    fun normalizePrefix(rawMac: String): String? {
        val hex = rawMac.trim()
            .uppercase()
            .replace(Regex("[^0-9A-F]"), "")
        if (hex.length < 6) return null
        val p = hex.take(6)
        return "${p.substring(0, 2)}:${p.substring(2, 4)}:${p.substring(4, 6)}"
    }

    fun lookupVendor(rawMac: String): String? {
        val prefix = normalizePrefix(rawMac) ?: return null
        return OUI_PREFIX_MAP[prefix]
    }
}
