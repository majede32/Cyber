package com.example.data.local

import androidx.room.Dao
import androidx.room.Delete
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.Update
import kotlinx.coroutines.flow.Flow

@Dao
interface AssetDao {
    @Query("SELECT * FROM assets ORDER BY createdAt DESC")
    fun observeAll(): Flow<List<AssetEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(asset: AssetEntity): Long

    @Update
    suspend fun update(asset: AssetEntity)

    @Delete
    suspend fun delete(asset: AssetEntity)

    @Query("DELETE FROM assets WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface EvidenceDao {
    @Query("SELECT * FROM evidence_items ORDER BY observedAt DESC")
    fun observeAll(): Flow<List<EvidenceEntity>>

    @Query("SELECT * FROM evidence_items WHERE assetId = :assetId ORDER BY observedAt DESC")
    fun observeForAsset(assetId: Long): Flow<List<EvidenceEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(item: EvidenceEntity): Long

    @Delete
    suspend fun delete(item: EvidenceEntity)

    @Query("DELETE FROM evidence_items WHERE id = :id")
    suspend fun deleteById(id: Long)
}

@Dao
interface CveEvaluationDao {
    @Query("SELECT * FROM cve_evaluations ORDER BY evaluatedAt DESC")
    fun observeAll(): Flow<List<CveEvaluationEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(evaluation: CveEvaluationEntity): Long

    @Query("DELETE FROM cve_evaluations WHERE id = :id")
    suspend fun deleteById(id: Long)

    @Query("DELETE FROM cve_evaluations")
    suspend fun clearAll()
}

@Dao
interface SecurityReportDao {
    @Query("SELECT * FROM security_reports ORDER BY createdAt DESC")
    fun observeAll(): Flow<List<SecurityReportEntity>>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun insert(report: SecurityReportEntity): Long

    @Query("DELETE FROM security_reports WHERE id = :id")
    suspend fun deleteById(id: Long)
}
