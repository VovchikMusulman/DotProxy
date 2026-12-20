package com.dotproxy.app.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.lifecycleScope
import com.dotproxy.app.BuildConfig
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
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import java.io.File

class MainActivity : ComponentActivity() {

    private var pendingRepairAfterPermission = false
    private var pendingApkToInstall: File? = null
    private var lastAutoUpdateCheckMs: Long = 0L
    private val autoUpdateTrigger = MutableStateFlow(false)

    private lateinit var updater: ApkUpdater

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

    private val installPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        val file = pendingApkToInstall
        if (file != null && updater.canInstallPackages()) {
            pendingApkToInstall = null
            updater.launchInstaller(file)
        } else if (file != null) {
            Toast.makeText(
                this,
                "Разрешите установку из этого источника, чтобы обновить DotProxy",
                Toast.LENGTH_LONG
            ).show()
        }
    }

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* optional */ }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (intent.getBooleanExtra(EXTRA_START_UPDATE, false)) {
            intent.removeExtra(EXTRA_START_UPDATE)
            autoUpdateTrigger.value = true
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        requestNotificationPermissionIfNeeded()
        val repository = (application as DotProxyApp).repository
        updater = ApkUpdater(this)

        if (intent?.getBooleanExtra(EXTRA_START_UPDATE, false) == true) {
            intent.removeExtra(EXTRA_START_UPDATE)
            autoUpdateTrigger.value = true
        }

        setContent {
            DotProxyTheme {
                val scope = rememberCoroutineScope()
                val lifecycleOwner = LocalLifecycleOwner.current
                val runtime by SettingsRepository.runtime.collectAsState()
                val logs by SettingsRepository.logs.collectAsState()
                val availableUpdate by SettingsRepository.availableUpdate.collectAsState()
                val triggerUpdateNow by autoUpdateTrigger.collectAsState()
                val settings by repository.settingsFlow.collectAsState(initial = AppSettings())

                var showExpert by remember { mutableStateOf(false) }
                var strategies by remember { mutableStateOf<List<DpiStrategy>>(emptyList()) }
                var downloadPercent by remember { mutableStateOf<Int?>(null) }
                var expertUpdateStatus by remember { mutableStateOf<String?>(null) }

                fun startInAppUpdate(info: UpdateInfo) {
                    if (downloadPercent != null) return
                    scope.launch {
                        downloadPercent = 0
                        val apkFile = updater.downloadApk(info) { pct ->
                            lifecycleScope.launch { downloadPercent = pct }
                        }
                        downloadPercent = null
                        if (apkFile == null) {
                            Toast.makeText(
                                this@MainActivity,
                                "Не удалось скачать обновление. Проверьте интернет.",
                                Toast.LENGTH_LONG
                            ).show()
                            return@launch
                        }
                        if (!updater.canInstallPackages()) {
                            pendingApkToInstall = apkFile
                            Toast.makeText(
                                this@MainActivity,
                                "Разрешите установку обновлений для DotProxy (один раз)",
                                Toast.LENGTH_LONG
                            ).show()
                            runCatching {
                                installPermissionLauncher.launch(updater.buildUnknownSourcesIntent())
                            }
                        } else {
                            updater.launchInstaller(apkFile)
                        }
                    }
                }

                // Automatically check for updates whenever the user opens/returns to the app
                DisposableEffect(lifecycleOwner, settings.githubReleasesRepo) {
                    val observer = LifecycleEventObserver { _, event ->
                        if (event == Lifecycle.Event.ON_RESUME) {
                            val now = System.currentTimeMillis()
                            if (now - lastAutoUpdateCheckMs >= 10 * 60_000L) {
                                lastAutoUpdateCheckMs = now
                                scope.launch {
                                    strategies = repository.getStrategies()
                                    val found = updater.checkForUpdate(settings.githubReleasesRepo)
                                    if (found != null) {
                                        SettingsRepository.setAvailableUpdate(found)
                                    }
                                }
                            }
                        }
                    }
                    lifecycleOwner.lifecycle.addObserver(observer)
                    onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
                }

                // If user tapped the background update notification, immediately download & install!
                LaunchedEffect(triggerUpdateNow, settings.githubReleasesRepo) {
                    if (triggerUpdateNow) {
                        autoUpdateTrigger.value = false
                        val info = availableUpdate ?: updater.checkForUpdate(settings.githubReleasesRepo)
                        if (info != null) {
                            SettingsRepository.setAvailableUpdate(info)
                            startInAppUpdate(info)
                        }
                    }
                }

                if (showExpert) {
                    ExpertScreen(
                        settings = settings,
                        strategies = strategies,
                        logs = logs,
                        updateCheckStatus = expertUpdateStatus,
                        onCheckUpdateNow = {
                            scope.launch {
                                expertUpdateStatus = "Проверяем GitHub…"
                                val found = updater.checkForUpdate(settings.githubReleasesRepo)
                                if (found != null) {
                                    SettingsRepository.setAvailableUpdate(found)
                                    expertUpdateStatus = "Доступна v${found.versionName} — скачиваем…"
                                    showExpert = false
                                    startInAppUpdate(found)
                                } else {
                                    expertUpdateStatus = "Установлена актуальная v${BuildConfig.VERSION_NAME}"
                                }
                            }
                        },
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
                        availableUpdateVersion = availableUpdate?.versionName,
                        updateDownloadPercent = downloadPercent,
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
                            lastAutoUpdateCheckMs = 0L
                            scope.launch {
                                updater.checkForUpdate(settings.githubReleasesRepo)?.let {
                                    SettingsRepository.setAvailableUpdate(it)
                                }
                            }
                            startVpnWithPermission(repair = true)
                        },
                        onUpdateClick = {
                            val info = availableUpdate ?: return@MainScreen
                            startInAppUpdate(info)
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

    companion object {
        const val EXTRA_START_UPDATE = "com.dotproxy.app.EXTRA_START_UPDATE"
    }
}
