package com.example.core

import android.content.Context
import com.example.core.mitm.MitmCa
import com.example.data.local.AppDatabase
import com.example.data.preferences.SettingsRepository
import com.example.data.repository.TunnelRepository
import com.example.network.NetworkSyncManager
import com.example.network.ParallelTunnelEngine
import kotlinx.coroutines.launch

class AppContainer private constructor(context: Context) {
    private val appContext = context.applicationContext

    val database: AppDatabase = AppDatabase.getInstance(appContext)
    val tunnelRepository: TunnelRepository = TunnelRepository(database)
    val settingsRepository: SettingsRepository = SettingsRepository(appContext)
    val mitmCa: MitmCa by lazy { MitmCa(appContext) }
    val tunnelEngine: ParallelTunnelEngine = ParallelTunnelEngine()
    val lonaAiEngine: com.example.core.ai.LonaAiEngine = com.example.core.ai.LonaAiEngine(
        context = appContext,
        repository = tunnelRepository,
        settingsRepository = settingsRepository,
        engine = tunnelEngine
    )
    val networkSyncManager: NetworkSyncManager = NetworkSyncManager(
        context = appContext,
        repository = tunnelRepository,
        settingsRepository = settingsRepository,
        engine = tunnelEngine
    ).apply {
        runCatching { startObserving() }
    }

    init {
        com.example.network.VlessProcessManager.appContext = appContext
        // continue the autonomous VLESS hunt if the user left it on
        runCatching { lonaAiEngine.resumeVlessAutoPilot() }
        // apply the saved "log dedup" switch at startup (it used to take effect only at the moment it was toggled)
        kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.SupervisorJob() + kotlinx.coroutines.Dispatchers.Default).launch {
            settingsRepository.settingsFlow.collect { com.example.core.logging.TunnelLogger.dedupEnabled = it.logDedupEnabled }
        }
    }

    companion object {
        @Volatile
        private var instance: AppContainer? = null

        fun get(context: Context): AppContainer {
            return instance ?: synchronized(this) {
                instance ?: AppContainer(context).also { instance = it }
            }
        }
    }
}
