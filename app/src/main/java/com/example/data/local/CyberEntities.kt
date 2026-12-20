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
    val sourceEngine: String, // MANUAL, IDENTITY_V52, UNIFIED_V402, NETWORK_DIAG
    val indicatorKey: String,
    val observedValue: String,
    val extractedVendor: String,
    val extractedProduct: String,
    val extractedVersion: String,
    val confidence: Int, // 0..100
    val notes: String,
    val observedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "cve_evaluations")
data class CveEvaluationEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val cveId: String,
    val assetId: Long?,
    val assetName: String,
    val targetVendor: String,
    val targetProduct: String,
    val targetVersion: String,
    val targetCpe: String,
    val ruleVendor: String,
    val ruleProduct: String,
    val versionRangeDesc: String,
    val verdict: String, // MATCH, NO_MATCH, INSUFFICIENT_EVIDENCE
    val confidenceScore: Int, // 0..100
    val severity: String, // CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN
    val source: String, // NVD_SQLITE, MANUAL_RULE
    val reasoningTrace: String,
    val evaluatedAt: Long = System.currentTimeMillis()
)

@Entity(tableName = "security_reports")
data class SecurityReportEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val title: String,
    val scopeSummary: String,
    val executiveSummary: String,
    val assetCount: Int,
    val evidenceCount: Int,
    val matchCount: Int,
    val noMatchCount: Int,
    val insufficientCount: Int,
    val nvdSourceLabel: String,
    val markdownBody: String,
    val createdAt: Long = System.currentTimeMillis()
)
