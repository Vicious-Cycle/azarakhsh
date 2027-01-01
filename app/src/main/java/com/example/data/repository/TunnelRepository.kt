package com.example.data.repository

import com.example.data.local.AppDatabase
import com.example.data.local.CleanIpEntity
import com.example.data.local.ConnectionReportEntity
import com.example.data.local.PendingSyncTaskEntity
import com.example.data.local.ServerEndpointEntity
import com.example.data.local.SubscriptionEntity
import com.example.data.model.EndpointType
import com.example.data.model.IpProvider
import com.example.data.model.SyncStatus
import kotlinx.coroutines.flow.Flow
import org.json.JSONObject

class TunnelRepository(private val db: AppDatabase) {

    private val serverDao = db.serverEndpointDao()
    private val cleanIpDao = db.cleanIpDao()
    private val reportDao = db.connectionReportDao()
    private val syncTaskDao = db.pendingSyncTaskDao()
    private val subscriptionDao = db.subscriptionDao()

    val serversFlow: Flow<List<ServerEndpointEntity>> = serverDao.observeAll()
    val cleanIpsFlow: Flow<List<CleanIpEntity>> = cleanIpDao.observeAll()
    val reportsFlow: Flow<List<ConnectionReportEntity>> = reportDao.observeRecent()
    val pendingSyncTasksFlow: Flow<List<PendingSyncTaskEntity>> = syncTaskDao.observeAll()
    val pendingSyncCountFlow: Flow<Int> = syncTaskDao.observeCount()
    val subscriptionsFlow: Flow<List<SubscriptionEntity>> = subscriptionDao.observeAll()

    suspend fun getParallelActiveServers(): List<ServerEndpointEntity> = serverDao.getParallelActiveList()

    suspend fun getAllServersOnce(): List<ServerEndpointEntity> = serverDao.getAllOnce()

    suspend fun addOrUpdateServer(endpoint: ServerEndpointEntity, isOnline: Boolean): Long {
        val status = if (isOnline) SyncStatus.PENDING_SYNC else SyncStatus.OFFLINE_DRAFT
        val toSave = endpoint.copy(syncStatus = status.name)
        val id = serverDao.insert(toSave)
        val actualId = if (endpoint.id > 0L) endpoint.id else id
        if (toSave.isParallelActive) {
            enforceExclusiveSelection(actualId, toSave.endpointType)
        }
        enqueueSyncTask(
            taskType = "VERIFY_ENDPOINT",
            targetId = actualId.toString(),
            payload = JSONObject().apply {
                put("url", toSave.url)
                put("type", toSave.type)
            }.toString()
        )
        return actualId
    }

    suspend fun updateServerHealth(
        id: Long,
        latencyMs: Int,
        isHealthy: Boolean,
        syncStatus: SyncStatus = SyncStatus.SYNCED
    ) {
        val existing = serverDao.getById(id) ?: return
        val updated = existing.copy(
            lastLatencyMs = latencyMs,
            isHealthy = isHealthy,
            successCount = if (isHealthy) existing.successCount + 1 else existing.successCount,
            failureCount = if (!isHealthy) existing.failureCount + 1 else existing.failureCount,
            lastCheckedMs = System.currentTimeMillis(),
            syncStatus = syncStatus.name
        )
        serverDao.update(updated)
    }

    suspend fun toggleServerParallelActive(endpoint: ServerEndpointEntity) {
        val enabling = !endpoint.isParallelActive
        serverDao.update(endpoint.copy(isParallelActive = enabling))
        // Multiple GAS_SCRIPT nodes may stay active alongside 1 Cloudflare worker (HYBRID_BRIDGE / CF_WORKER_WS).
        if (enabling) {
            enforceExclusiveSelection(endpoint.id, endpoint.endpointType)
        }
    }

    private suspend fun enforceExclusiveSelection(keepId: Long, activeType: EndpointType) {
        serverDao.getAllOnce()
            .filter { it.id != keepId && it.isParallelActive }
            .forEach { other ->
                val keepOther = when (activeType) {
                    EndpointType.GAS_SCRIPT ->
                        other.endpointType == EndpointType.GAS_SCRIPT ||
                            other.endpointType == EndpointType.HYBRID_BRIDGE ||
                            other.endpointType == EndpointType.CF_WORKER_WS
                    EndpointType.HYBRID_BRIDGE ->
                        other.endpointType == EndpointType.GAS_SCRIPT ||
                            other.endpointType == EndpointType.CF_WORKER_WS
                    EndpointType.CF_WORKER_WS ->
                        other.endpointType == EndpointType.GAS_SCRIPT ||
                            other.endpointType == EndpointType.HYBRID_BRIDGE
                    else -> false
                }
                if (!keepOther) {
                    serverDao.update(other.copy(isParallelActive = false))
                }
            }
    }

    suspend fun deleteServer(id: Long) {
        serverDao.deleteById(id)
    }

    suspend fun saveCleanIps(provider: IpProvider, ips: List<CleanIpEntity>) {
        cleanIpDao.clearByProvider(provider.name)
        cleanIpDao.upsertAll(ips)
    }

    suspend fun selectCleanIp(ip: String, provider: IpProvider) {
        cleanIpDao.selectIpForProvider(ip, provider.name)
    }

    suspend fun recordConnectionReport(report: ConnectionReportEntity, isOnline: Boolean): Long {
        val status = if (isOnline) SyncStatus.PENDING_SYNC else SyncStatus.OFFLINE_DRAFT
        val savedId = reportDao.insert(report.copy(syncStatus = status.name))
        enqueueSyncTask(
            taskType = "SYNC_REPORT",
            targetId = savedId.toString(),
            payload = JSONObject().apply {
                put("stability", report.stabilityScore)
                put("avgLatency", report.avgLatencyMs)
                put("downloadBytes", report.downloadBytes)
                put("uploadBytes", report.uploadBytes)
            }.toString()
        )
        return savedId
    }

    suspend fun markReportSynced(id: Long) {
        reportDao.updateSyncStatus(id, SyncStatus.SYNCED.name)
    }

    suspend fun markServerSynced(id: Long) {
        serverDao.updateSyncStatus(id, SyncStatus.SYNCED.name)
    }

    suspend fun clearReports() {
        reportDao.clearAll()
    }

    suspend fun enqueueSyncTask(taskType: String, targetId: String, payload: String) {
        syncTaskDao.insert(
            PendingSyncTaskEntity(
                taskType = taskType,
                targetId = targetId,
                payloadJson = payload
            )
        )
    }

    suspend fun getPendingSyncTasksOnce(): List<PendingSyncTaskEntity> = syncTaskDao.getAllOnce()

    suspend fun incrementSyncRetry(task: PendingSyncTaskEntity) {
        syncTaskDao.update(task.copy(retryCount = task.retryCount + 1))
    }

    suspend fun completeSyncTask(taskId: Long) {
        syncTaskDao.deleteById(taskId)
    }

    suspend fun getAllSubscriptionsOnce(): List<SubscriptionEntity> = subscriptionDao.getAllOnce()

    suspend fun getSubscriptionById(id: Long): SubscriptionEntity? = subscriptionDao.getById(id)

    suspend fun addOrUpdateSubscription(sub: SubscriptionEntity): Long {
        return if (sub.id > 0L) {
            subscriptionDao.update(sub)
            sub.id
        } else {
            subscriptionDao.insert(sub)
        }
    }

    suspend fun deleteSubscription(subId: Long) {
        serverDao.deleteBySubscriptionId(subId)
        subscriptionDao.deleteById(subId)
    }

    suspend fun replaceSubscriptionServers(subId: Long, newServers: List<ServerEndpointEntity>) {
        val existing = serverDao.getBySubscriptionId(subId)
        val activeUrls = existing.filter { it.isParallelActive }.map { it.url }.toSet()
        serverDao.deleteBySubscriptionId(subId)
        newServers.forEach { srv ->
            val wasActive = srv.url in activeUrls
            serverDao.insert(
                srv.copy(
                    id = 0L,
                    subscriptionId = subId,
                    isParallelActive = wasActive,
                    syncStatus = SyncStatus.SYNCED.name
                )
            )
        }
    }

}
