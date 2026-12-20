package com.example.data.repository

import com.example.data.local.AssetDao
import com.example.data.local.AssetEntity
import com.example.data.local.CveEvaluationDao
import com.example.data.local.CveEvaluationEntity
import com.example.data.local.EvidenceDao
import com.example.data.local.EvidenceEntity
import com.example.data.local.SecurityReportDao
import com.example.data.local.SecurityReportEntity
import kotlinx.coroutines.flow.Flow

class CyberLabRepository(
    private val assetDao: AssetDao,
    private val evidenceDao: EvidenceDao,
    private val cveEvaluationDao: CveEvaluationDao,
    private val securityReportDao: SecurityReportDao
) {
    val assets: Flow<List<AssetEntity>> = assetDao.observeAll()
    val evidenceItems: Flow<List<EvidenceEntity>> = evidenceDao.observeAll()
    val evaluations: Flow<List<CveEvaluationEntity>> = cveEvaluationDao.observeAll()
    val reports: Flow<List<SecurityReportEntity>> = securityReportDao.observeAll()

    suspend fun saveAsset(asset: AssetEntity): Long = assetDao.insert(asset)
    suspend fun updateAsset(asset: AssetEntity) = assetDao.update(asset)
    suspend fun deleteAsset(id: Long) = assetDao.deleteById(id)

    suspend fun saveEvidence(item: EvidenceEntity): Long = evidenceDao.insert(item)
    suspend fun deleteEvidence(id: Long) = evidenceDao.deleteById(id)

    suspend fun saveEvaluation(evaluation: CveEvaluationEntity): Long =
        cveEvaluationDao.insert(evaluation)

    suspend fun deleteEvaluation(id: Long) = cveEvaluationDao.deleteById(id)
    suspend fun clearEvaluations() = cveEvaluationDao.clearAll()

    suspend fun saveReport(report: SecurityReportEntity): Long = securityReportDao.insert(report)
    suspend fun deleteReport(id: Long) = securityReportDao.deleteById(id)
}
