package com.dotproxy.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.dotproxy.app.DotProxyApp
import com.dotproxy.app.R
import com.dotproxy.app.data.ConnectionState
import com.dotproxy.app.data.ServiceStatus
import com.dotproxy.app.data.SettingsRepository
import com.dotproxy.app.engine.AutoPickerEngine
import com.dotproxy.app.engine.ByeDpiController
import com.dotproxy.app.engine.ByeDpiProcessService
import com.dotproxy.app.engine.NetworkIdentifier
import com.dotproxy.app.ui.MainActivity
import com.dotproxy.app.updater.ApkUpdater
import com.dotproxy.app.updater.UpdateInfo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import mobile.EventListener
import mobile.Mobile
import mobile.Protector

class DotProxyVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private lateinit var repository: SettingsRepository
    private lateinit var byeDpi: ByeDpiController
    private lateinit var autoPicker: AutoPickerEngine

    private var vpnInterface: ParcelFileDescriptor? = null
    private var startJob: Job? = null
    private var watchdogJob: Job? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var currentNetworkKey: String = ""
    private var lastNotifiedUpdateVersion: String = ""

    private val protector = object : Protector {
        override fun protect(fd: Int): Boolean {
            // Before establish(), Android VpnService.protect() returns false; no TUN exists yet so sockets are already direct.
            if (vpnInterface == null) return true
            return this@DotProxyVpnService.protect(fd)
        }
    }

    private val goLogger = object : EventListener {
        override fun onLog(message: String) {
            SettingsRepository.appendLog(message)
        }
    }

    override fun onCreate() {
        super.onCreate()
        repository = (application as DotProxyApp).repository
        byeDpi = ByeDpiController(this)
        autoPicker = AutoPickerEngine(this, repository, byeDpi)
        ensureNotificationChannel()
        val protectPath = java.io.File(filesDir, "protect.sock").absolutePath
        runCatching { Mobile.startProtectServer(protectPath, protector) }
            .onFailure { SettingsRepository.appendLog("ProtectServer error: ${it.message}") }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpnSession()
                return START_NOT_STICKY
            }
            ACTION_REPAIR -> {
                startForeground(NOTIFICATION_ID, buildNotification("Подбираем рабочий профиль…"))
                launchConnectionFlow(forceRescan = true)
                return START_STICKY
            }
            else -> {
                startForeground(NOTIFICATION_ID, buildNotification("Подключение…"))
                launchConnectionFlow(forceRescan = false)
                return START_STICKY
            }
        }
    }

    private fun launchConnectionFlow(forceRescan: Boolean) {
        startJob?.cancel()
        startJob = scope.launch {
            val protectFile = java.io.File(filesDir, "protect.sock")
            if (!protectFile.exists()) {
                runCatching { Mobile.startProtectServer(protectFile.absolutePath, protector) }
            }
            repository.setLastEnabled(true)

            if (!NetworkIdentifier.isOnline(this@DotProxyVpnService)) {
                SettingsRepository.updateRuntime {
                    it.copy(
                        state = ConnectionState.ERROR,
                        statusText = "Нет интернета",
                        youtubeStatus = ServiceStatus.FAILED,
                        telegramStatus = ServiceStatus.FAILED,
                        lastError = "Отсутствует подключение к сети"
                    )
                }
                updateNotification("Нет интернета")
                registerNetworkWatcher()
                return@launch
            }

            currentNetworkKey = NetworkIdentifier.getCurrentNetworkKey(this@DotProxyVpnService)
            SettingsRepository.updateRuntime {
                it.copy(
                    state = ConnectionState.PROBING,
                    statusText = if (forceRescan) "Ищем новый профиль…" else "Подбираем настройки…",
                    youtubeStatus = ServiceStatus.CHECKING,
                    telegramStatus = ServiceStatus.CHECKING,
                    whatsappStatus = ServiceStatus.CHECKING,
                    instagramStatus = ServiceStatus.CHECKING,
                    activeNetworkKey = currentNetworkKey,
                    lastError = null
                )
            }
            updateNotification("Подбираем настройки…")

            // Quietly refresh strategies.json in background
            launch { autoPicker.refreshRemoteStrategiesIfPossible() }

            val pick = autoPicker.pickBestProfile(
                networkKey = currentNetworkKey,
                forceRescan = forceRescan,
                protector = protector
            ) { progressText ->
                SettingsRepository.updateRuntime { it.copy(statusText = progressText) }
                updateNotification(progressText)
            }

            val settings = repository.getSettings()
            var socksAddr = ""
            var dropQuic = true

            if (!pick.useFallbackProxy && !pick.useWarp && pick.strategy != null) {
                SettingsRepository.updateRuntime {
                    it.copy(state = ConnectionState.CONNECTING, statusText = "Запускаем защиту…")
                }
                val dpiReady = byeDpi.startMain(pick.strategy.args, ByeDpiProcessService.DEFAULT_PORT)
                if (dpiReady) {
                    socksAddr = "127.0.0.1:${ByeDpiProcessService.DEFAULT_PORT}"
                }
                dropQuic = pick.strategy.dropQuic
            } else {
                byeDpi.stopMain()
            }

            // Establish or update TUN interface
            if (vpnInterface == null) {
                vpnInterface = buildTunInterface(settings.allowedPackages)
                val fd = vpnInterface?.fd
                if (fd == null || fd < 0) {
                    SettingsRepository.updateRuntime {
                        it.copy(
                            state = ConnectionState.ERROR,
                            statusText = "Ошибка запуска VPN",
                            lastError = "Не удалось открыть TUN-интерфейс"
                        )
                    }
                    stopSelf()
                    return@launch
                }

                try {
                    Mobile.start(
                        fd,
                        1500,
                        socksAddr,
                        dropQuic,
                        settings.tgCfWorkerUrl,
                        settings.fallbackProxyUri,
                        pick.useFallbackProxy,
                        pick.metaUseFallback,
                        pick.useWarp,
                        pick.metaUseWarp,
                        protector,
                        goLogger
                    )
                } catch (e: Exception) {
                    SettingsRepository.appendLog("Go core start error: ${e.message}")
                    SettingsRepository.updateRuntime {
                        it.copy(
                            state = ConnectionState.ERROR,
                            statusText = "Ошибка ядра",
                            lastError = e.message
                        )
                    }
                    stopVpnSession()
                    return@launch
                }
            } else {
                Mobile.updateConfig(
                    socksAddr,
                    dropQuic,
                    settings.tgCfWorkerUrl,
                    settings.fallbackProxyUri,
                    pick.useFallbackProxy,
                    pick.metaUseFallback,
                    pick.useWarp,
                    pick.metaUseWarp
                )
            }

            val ytOk = pick.youtubeStatus in setOf(ServiceStatus.OK, ServiceStatus.FALLBACK)
            val tgOk = pick.telegramStatus in setOf(ServiceStatus.OK, ServiceStatus.FALLBACK)
            val waOk = pick.whatsappStatus in setOf(ServiceStatus.OK, ServiceStatus.FALLBACK)
            val igOk = pick.instagramStatus in setOf(ServiceStatus.OK, ServiceStatus.FALLBACK)
            val allFourOk = ytOk && tgOk && waOk && igOk
            val coreOk = ytOk && tgOk

            val statusLabel = when {
                allFourOk -> "Всё работает"
                coreOk && waOk && !igOk -> "Работает (для Instagram нужен прокси)"
                coreOk -> "YouTube и Telegram работают"
                tgOk && !ytOk -> "Telegram работает, YouTube ограничен"
                ytOk -> "YouTube работает"
                else -> "Подключено (ограниченный доступ)"
            }

            val strategyTitle = when {
                pick.useFallbackProxy -> "Резервный прокси"
                pick.useWarp -> "Cloudflare WARP+AWG"
                pick.metaUseWarp -> "${pick.strategy?.name ?: "Базовый"} + WARP (IG)"
                else -> pick.strategy?.name ?: "Базовый"
            }

            SettingsRepository.updateRuntime {
                it.copy(
                    state = if (ytOk || tgOk || waOk || igOk) {
                        ConnectionState.CONNECTED
                    } else {
                        ConnectionState.ERROR
                    },
                    statusText = statusLabel,
                    youtubeStatus = pick.youtubeStatus,
                    telegramStatus = pick.telegramStatus,
                    whatsappStatus = pick.whatsappStatus,
                    instagramStatus = pick.instagramStatus,
                    activeStrategyName = strategyTitle,
                    activeNetworkKey = currentNetworkKey,
                    usingFallbackProxy = pick.useFallbackProxy,
                    metaUsingFallback = pick.metaUseFallback,
                    usingWarp = pick.useWarp,
                    metaUsingWarp = pick.metaUseWarp,
                    usingTgWorker = pick.usingTgWorker,
                    lastError = pick.diagnosticNote
                )
            }
            updateNotification("$statusLabel • $strategyTitle")
            registerNetworkWatcher()
            startWatchdog()
        }
    }

    private fun buildTunInterface(allowedPackages: Set<String>): ParcelFileDescriptor? {
        // Pure IPv4 TUN so Android apps do not send unreachable IPv6 AAAA traffic on IPv4 ISPs.
        val builder = Builder()
            .setSession("DotProxy")
            .setMtu(1500)
            .addAddress("10.10.0.2", 30)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .addDnsServer("8.8.8.8")

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        // Smart split-tunneling: intercept only installed target apps (YouTube, SmartTube, Telegram, browsers)
        // Banks, Gosuslugi, and all other apps bypass VPN completely!
        var addedAny = false
        for (pkg in allowedPackages) {
            if (pkg == packageName) continue
            runCatching {
                builder.addAllowedApplication(pkg)
                addedAny = true
            }
        }
        if (!addedAny) {
            runCatching { builder.addDisallowedApplication(packageName) }
        }

        return builder.establish()
    }

    private fun registerNetworkWatcher() {
        if (networkCallback != null) return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                scope.launch {
                    delay(1200)
                    val newKey = NetworkIdentifier.getCurrentNetworkKey(this@DotProxyVpnService)
                    if (newKey != currentNetworkKey && newKey != "offline") {
                        SettingsRepository.appendLog("Смена сети: $currentNetworkKey -> $newKey")
                        launchConnectionFlow(forceRescan = false)
                    }
                }
            }
        }
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun startWatchdog() {
        watchdogJob?.cancel()
        watchdogJob = scope.launch {
            // Check for new app release quietly right after connecting
            checkAndNotifyAppUpdate()

            var consecutiveFailures = 0
            var ticksSinceUpdateCheck = 0
            while (isActive) {
                delay(90_000) // Check every 90 seconds quietly
                if (!NetworkIdentifier.isOnline(this@DotProxyVpnService)) continue

                ticksSinceUpdateCheck++
                if (ticksSinceUpdateCheck >= 160) { // Every ~4 hours
                    ticksSinceUpdateCheck = 0
                    checkAndNotifyAppUpdate()
                }

                val runtime = SettingsRepository.runtime.value
                if (runtime.state != ConnectionState.CONNECTED) continue

                val settings = repository.getSettings()
                val ytOk = when {
                    runtime.usingFallbackProxy && settings.fallbackProxyUri.isNotBlank() ->
                        Mobile.probeYouTubeThroughFallback(settings.fallbackProxyUri, protector, 5000).success
                    runtime.usingWarp ->
                        Mobile.probeURLThroughWarp("https://www.youtube.com/generate_204", 5000).success
                    else ->
                        autoPicker.probeYouTubeViaLocalSocks(ByeDpiProcessService.DEFAULT_PORT).success
                }

                if (ytOk) {
                    consecutiveFailures = 0
                } else {
                    consecutiveFailures++
                    SettingsRepository.appendLog("Watchdog: YouTube check failed ($consecutiveFailures/2)")
                    if (consecutiveFailures >= 2) {
                        consecutiveFailures = 0
                        SettingsRepository.appendLog("Watchdog: запускаем автовосстановление профиля")
                        launchConnectionFlow(forceRescan = true)
                        return@launch
                    }
                }
            }
        }
    }

    private fun stopVpnSession() {
        startJob?.cancel()
        watchdogJob?.cancel()
        unregisterNetworkWatcher()

        scope.launch {
            repository.setLastEnabled(false)
            runCatching { Mobile.stop() }
            runCatching { Mobile.stopProtectServer() }
            runCatching { byeDpi.stopMain() }
            runCatching { byeDpi.stopProbe() }
            runCatching { vpnInterface?.close() }
            vpnInterface = null

            SettingsRepository.updateRuntime {
                it.copy(
                    state = ConnectionState.DISCONNECTED,
                    statusText = "Отключено",
                    youtubeStatus = ServiceStatus.UNKNOWN,
                    telegramStatus = ServiceStatus.UNKNOWN,
                    whatsappStatus = ServiceStatus.UNKNOWN,
                    instagramStatus = ServiceStatus.UNKNOWN,
                    activeStrategyName = "",
                    usingFallbackProxy = false,
                    metaUsingFallback = false,
                    usingWarp = false,
                    metaUsingWarp = false,
                    usingTgWorker = false,
                    lastError = null
                )
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun unregisterNetworkWatcher() {
        val cb = networkCallback ?: return
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        runCatching { cm?.unregisterNetworkCallback(cb) }
        networkCallback = null
    }

    override fun onRevoke() {
        stopVpnSession()
        super.onRevoke()
    }

    override fun onDestroy() {
        unregisterNetworkWatcher()
        runCatching { Mobile.stop() }
        runCatching { Mobile.stopProtectServer() }
        runCatching { vpnInterface?.close() }
        scope.cancel()
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val channel = NotificationChannel(
                CHANNEL_ID,
                "DotProxy защита",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                description = "Статус локальной работы YouTube и Telegram"
                setShowBadge(false)
            }
            val updateChannel = NotificationChannel(
                UPDATE_CHANNEL_ID,
                "Обновления DotProxy",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Уведомления о выходе новых версий приложения"
            }
            nm?.createNotificationChannel(channel)
            nm?.createNotificationChannel(updateChannel)
        }
    }

    private suspend fun checkAndNotifyAppUpdate() {
        val repo = repository.getSettings().githubReleasesRepo
        val info = ApkUpdater(this).checkForUpdate(repo) ?: return
        SettingsRepository.setAvailableUpdate(info)
        if (info.versionName != lastNotifiedUpdateVersion) {
            lastNotifiedUpdateVersion = info.versionName
            showUpdateNotification(info)
        }
    }

    private fun showUpdateNotification(info: UpdateInfo) {
        val updateIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(MainActivity.EXTRA_START_UPDATE, true)
        }
        val pending = PendingIntent.getActivity(
            this,
            202,
            updateIntent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val notification = NotificationCompat.Builder(this, UPDATE_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_dotproxy_tile)
            .setContentTitle("Доступно обновление DotProxy v${info.versionName}")
            .setContentText("Нажмите, чтобы обновить приложение поверх текущего")
            .setAutoCancel(true)
            .setContentIntent(pending)
            .build()
        getSystemService(NotificationManager::class.java)?.notify(UPDATE_NOTIFICATION_ID, notification)
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, DotProxyVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_dotproxy_tile)
            .setContentTitle("DotProxy")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(0, "Выключить", stopIntent)
            .build()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm?.notify(NOTIFICATION_ID, buildNotification(text))
    }

    companion object {
        const val ACTION_START = "com.dotproxy.app.VPN_START"
        const val ACTION_STOP = "com.dotproxy.app.VPN_STOP"
        const val ACTION_REPAIR = "com.dotproxy.app.VPN_REPAIR"
        private const val CHANNEL_ID = "dotproxy_vpn"
        private const val UPDATE_CHANNEL_ID = "dotproxy_updates"
        private const val NOTIFICATION_ID = 101
        private const val UPDATE_NOTIFICATION_ID = 102

        fun start(context: Context) {
            val intent = Intent(context, DotProxyVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, DotProxyVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        fun repair(context: Context) {
            val intent = Intent(context, DotProxyVpnService::class.java).setAction(ACTION_REPAIR)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }
    }
}
