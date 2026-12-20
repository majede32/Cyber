package com.example.data.local

import androidx.room.Entity
import androidx.room.PrimaryKey

@Entity(tableName = "assets")
data class AssetEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val name: String,
    val targetIdentifier: String,
    val assetType: String, // WEB_APP, HOST, DEVICE, SERVICE
    val vendor: String,
    val product: String,
    val version: String,
    val cpeString: String,
    val notes: String,
    val createdAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "evidence_items")
data class EvidenceEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val assetId: Long?,
    val assetLabel: String,
    val category: String, // HEADER, BANNER, CERTIFICATE, CONFIG, VERSION, LOG
    val sourceEngine: String, // MANUAL, NATIVE_TCP_PROBE, NATIVE_WEB_FP, NATIVE_TLS_ANALYZER, NATIVE_DNS_ANALYZER, NETWORK_DIAG
    val indicatorKey: String,
    val observedValue: String,
    val extractedVendor: String,
    val extractedProduct: String,
    val extractedVersion: String,
    val confidence: Int, // 0..100
    val notes: String,
    val observedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "security_reports")
data class SecurityReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val title: String,
    val scopeSummary: String,
    val executiveSummary: String,
    val assetCount: Int,
    val evidenceCount: Int,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val sourceLabel: String,
    val markdownBody: String,
    val createdAt: Long = System.currentTimeMillis()
)
