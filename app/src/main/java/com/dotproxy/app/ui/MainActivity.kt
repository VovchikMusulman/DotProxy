package com.dotproxy.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import com.dotproxy.app.DotProxyApp
import com.dotproxy.app.data.AppSettings
import com.dotproxy.app.data.ConnectionState
import com.dotproxy.app.data.DpiStrategy
import com.dotproxy.app.data.SettingsRepository
import com.dotproxy.app.service.DotProxyVpnService
import com.dotproxy.app.ui.screens.ExpertScreen
import com.dotproxy.app.ui.screens.MainScreen
import com.dotproxy.app.ui.theme.DotProxyTheme
import com.dotproxy.app.updater.ApkUpdater
import com.dotproxy.app.updater.UpdateInfo
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private var pendingRepairAfterPermission = false

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            if (pendingRepairAfterPermission) {
                DotProxyVpnService.repair(this)
            } else {
                DotProxyVpnService.start(this)
            }
        }
        pendingRepairAfterPermission = false
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        requestNotificationPermissionIfNeeded()
        val repository = (application as DotProxyApp).repository
        val updater = ApkUpdater(this)

        setContent {
            DotProxyTheme {
                val scope = rememberCoroutineScope()
                val runtime by SettingsRepository.runtime.collectAsState()
                val logs by SettingsRepository.logs.collectAsState()
                val settings by repository.settingsFlow.collectAsState(initial = AppSettings())

                var showExpert by remember { mutableStateOf(false) }
                var strategies by remember { mutableStateOf<List<DpiStrategy>>(emptyList()) }
                var updateInfo by remember { mutableStateOf<UpdateInfo?>(null) }

                LaunchedEffect(settings.githubReleasesRepo) {
                    strategies = repository.getStrategies()
                    updateInfo = updater.checkForUpdate(settings.githubReleasesRepo)
                }

                if (showExpert) {
                    ExpertScreen(
                        settings = settings,
                        strategies = strategies,
                        logs = logs,
                        onSaveSettings = { updated ->
                            scope.launch {
                                repository.updateSettings { updated }
                                strategies = repository.getStrategies()
                            }
                        },
                        onClearCache = {
                            scope.launch {
                                repository.clearNetworkCache()
                                repository.clearWarpCredentials()
                                SettingsRepository.appendLog("Кэш сетей и ключ WARP сброшены")
                            }
                        },
                        onClearLogs = { SettingsRepository.clearLogs() },
                        onBack = { showExpert = false }
                    )
                } else {
                    MainScreen(
                        runtime = runtime,
                        particleShape = settings.particleShape,
                        availableUpdateVersion = updateInfo?.versionName,
                        onToggleClick = {
                            val active = runtime.state == ConnectionState.CONNECTED ||
                                runtime.state == ConnectionState.CONNECTING ||
                                runtime.state == ConnectionState.PROBING
                            if (active) {
                                DotProxyVpnService.stop(this)
                            } else {
                                startVpnWithPermission(repair = false)
                            }
                        },
                        onRepairClick = {
                            startVpnWithPermission(repair = true)
                        },
                        onUpdateClick = {
                            val info = updateInfo ?: return@MainScreen
                            scope.launch { updater.downloadAndInstall(info) }
                        },
                        onOpenExpertMode = { showExpert = true }
                    )
                }
            }
        }
    }

    private fun startVpnWithPermission(repair: Boolean) {
        val prepareIntent: Intent? = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingRepairAfterPermission = repair
            vpnPermissionLauncher.launch(prepareIntent)
        } else if (repair) {
            DotProxyVpnService.repair(this)
        } else {
            DotProxyVpnService.start(this)
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this, Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
