package com.dotproxy.app.engine

import android.content.Context
import com.dotproxy.app.data.DpiStrategy
import com.dotproxy.app.data.NetworkProfileRecord
import com.dotproxy.app.data.ServiceStatus
import com.dotproxy.app.data.SettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import mobile.DiagResult
import mobile.EventListener
import mobile.Mobile
import mobile.Protector
import okhttp3.ConnectionPool
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

data class AutoPickResult(
    val strategy: DpiStrategy?,
    val useFallbackProxy: Boolean,
    val metaUseFallback: Boolean,
    val useWarp: Boolean,
    val metaUseWarp: Boolean,
    val youtubeStatus: ServiceStatus,
    val telegramStatus: ServiceStatus,
    val whatsappStatus: ServiceStatus,
    val instagramStatus: ServiceStatus,
    val usingTgWorker: Boolean,
    val latencyMs: Long,
    val diagnosticNote: String? = null
)

data class SocksProbeOutcome(
    val success: Boolean,
    val latencyMs: Long = 0,
    val bytesRead: Long = 0,
    val error: String? = null
)

private data class MetaProbeOutcome(
    val waStatus: ServiceStatus,
    val igStatus: ServiceStatus,
    val metaUseFallback: Boolean,
    val metaUseWarp: Boolean
)

/**
 * Automates strategy selection, TSPU hop-count / TTL diagnostics, remote strategies.json refresh,
 * DoH-protected probing for YouTube, Telegram, WhatsApp, and Instagram, plus zero-config
 * Cloudflare WARP + AmneziaWG fallback.
 */
class AutoPickerEngine(
    private val context: Context,
    private val repository: SettingsRepository,
    private val byeDpi: ByeDpiController
) {
    private val warpManager = WarpManager(repository)

    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()

    private val dohCache = ConcurrentHashMap<String, List<InetAddress>>()

    private val goLogger = object : EventListener {
        override fun onLog(message: String) {
            SettingsRepository.appendLog(message)
        }
    }

    private fun resolveStrategyWithDiag(strategy: DpiStrategy, diag: DiagResult?): DpiStrategy {
        val ttl1 = (diag?.recommendedFakeTTL?.takeIf { it > 0 } ?: 4).toString()
        val ttl2 = (diag?.secondaryFakeTTL?.takeIf { it > 0 } ?: 3).toString()
        val wsni = diag?.whiteSniDomain?.ifBlank { null } ?: "max.ru"

        val resolvedArgs = strategy.args.map { arg ->
            arg.replace("{ttl}", ttl1)
                .replace("{ttl2}", ttl2)
                .replace("{wsni}", wsni)
        }
        return strategy.copy(args = resolvedArgs)
    }

    private fun buildDoHDns(protector: Protector?): Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            dohCache[hostname]?.let { if (it.isNotEmpty()) return it }

            if (protector != null) {
                val csv = runCatching { Mobile.resolveIPv4DoH(hostname, protector) }.getOrNull()
                if (!csv.isNullOrBlank()) {
                    val parsed = csv.split(",")
                        .mapNotNull { ipStr ->
                            runCatching { InetAddress.getByName(ipStr.trim()) }.getOrNull()
                        }
                        .filterIsInstance<Inet4Address>()
                    if (parsed.isNotEmpty()) {
                        dohCache[hostname] = parsed
                        return parsed
                    }
                }
            }

            val sys = Dns.SYSTEM.lookup(hostname)
            val v4 = sys.filterIsInstance<Inet4Address>()
            val chosen = v4.ifEmpty { sys }
            if (chosen.isNotEmpty()) {
                dohCache[hostname] = chosen
            }
            return chosen
        }
    }

    private fun buildSocksClient(port: Int?, protector: Protector?, timeoutMs: Long = 4200): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .dns(buildDoHDns(protector))
            .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
            .retryOnConnectionFailure(false)
            .followRedirects(true)
        if (port != null) {
            builder.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port)))
        }
        return builder.build()
    }

    private fun requestWithWarmup(client: OkHttpClient, url: String, minBytes: Long = 0, attempts: Int = 2): Result<Long> {
        var lastErr: Throwable? = null
        for (attempt in 1..attempts) {
            try {
                val req = Request.Builder()
                    .url(url)
                    .header("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
                    .header("Connection", "close")
                    .build()
                client.newCall(req).execute().use { resp ->
                    val body = resp.body
                    var read = 0L
                    if (body != null) {
                        val buf = ByteArray(8192)
                        val stream = body.byteStream()
                        while (read < 32768L) {
                            val n = stream.read(buf)
                            if (n <= 0) break
                            read += n
                        }
                    }
                    if (minBytes > 0 && read < minBytes) {
                        throw IllegalStateException("short read ${read}B (code=${resp.code})")
                    }
                    return Result.success(read)
                }
            } catch (t: Throwable) {
                lastErr = t
            }
        }
        return Result.failure(lastErr ?: IllegalStateException("probe failed"))
    }

    suspend fun refreshRemoteStrategiesIfPossible(): Boolean = withContext(Dispatchers.IO) {
        val url = repository.getSettings().remoteStrategiesUrl
        if (url.isBlank()) return@withContext false
        runCatching {
            val req = Request.Builder().url(url).header("User-Agent", "DotProxy/1.3.1").build()
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use false
                val body = resp.body?.string() ?: return@use false
                val saved = repository.saveRemoteCatalog(body)
                if (saved) SettingsRepository.appendLog("Обновлена база стратегий (remote)")
                saved
            }
        }.getOrDefault(false)
    }

    suspend fun probeYouTubeViaLocalSocks(port: Int, protector: Protector? = null): SocksProbeOutcome = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val probeClient = buildSocksClient(port, protector, timeoutMs = 4200)

        val r1 = requestWithWarmup(probeClient, "https://www.youtube.com/generate_204")
        if (r1.isFailure) {
            return@withContext SocksProbeOutcome(success = false, error = "youtube.com: ${r1.exceptionOrNull()?.message}")
        }

        val r2 = requestWithWarmup(probeClient, "https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", minBytes = 1024)
        if (r2.isFailure) {
            return@withContext SocksProbeOutcome(success = false, error = "ytimg: ${r2.exceptionOrNull()?.message}")
        }

        val r3 = requestWithWarmup(probeClient, "https://manifest.googlevideo.com/api/manifest/dash/")
        if (r3.isFailure) {
            return@withContext SocksProbeOutcome(
                success = false,
                bytesRead = r2.getOrDefault(0),
                error = "googlevideo: ${r3.exceptionOrNull()?.message}"
            )
        }

        SocksProbeOutcome(
            success = true,
            latencyMs = System.currentTimeMillis() - start,
            bytesRead = r2.getOrDefault(0)
        )
    }

    private suspend fun probeMetaServices(
        selectedStrategy: DpiStrategy?,
        globalFallback: Boolean,
        globalWarp: Boolean,
        skipWarpAttempt: Boolean,
        fallbackUri: String,
        protector: Protector,
        onProgress: (String) -> Unit
    ): MetaProbeOutcome = withContext(Dispatchers.IO) {
        onProgress("Проверяем WhatsApp и Instagram…")

        if (globalFallback && fallbackUri.isNotBlank()) {
            val waFb = Mobile.probeURLThroughFallback("https://web.whatsapp.com/", fallbackUri, protector, 6000)
            val igFb = Mobile.probeURLThroughFallback("https://www.instagram.com/favicon.ico", fallbackUri, protector, 6000)
            return@withContext MetaProbeOutcome(
                waStatus = if (waFb.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                igStatus = if (igFb.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                metaUseFallback = true,
                metaUseWarp = false
            )
        }

        if (globalWarp) {
            val waW = Mobile.probeURLThroughWarp("https://web.whatsapp.com/", 6000)
            val igW = Mobile.probeURLThroughWarp("https://www.instagram.com/favicon.ico", 6000)
            return@withContext MetaProbeOutcome(
                waStatus = if (waW.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                igStatus = if (igW.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                metaUseFallback = false,
                metaUseWarp = true
            )
        }

        var waLocalOk = false
        var igLocalOk = false
        var probeRunning = false
        val probePort = byeDpi.nextProbePort()

        try {
            if (selectedStrategy != null && byeDpi.startProbe(selectedStrategy.args, probePort)) {
                probeRunning = true
                val socksClient = buildSocksClient(probePort, protector, timeoutMs = 2800)
                waLocalOk = requestWithWarmup(socksClient, "https://web.whatsapp.com/", attempts = 2).isSuccess
                igLocalOk = requestWithWarmup(socksClient, "https://www.instagram.com/favicon.ico", attempts = 1).isSuccess
            }

            if (!waLocalOk) {
                val directClient = buildSocksClient(port = null, protector = protector, timeoutMs = 3500)
                waLocalOk = requestWithWarmup(directClient, "https://web.whatsapp.com/", attempts = 1).isSuccess
            }

            var waStatus = if (waLocalOk) ServiceStatus.OK else ServiceStatus.FAILED
            var igStatus = if (igLocalOk) ServiceStatus.OK else ServiceStatus.FAILED
            var metaUseFallback = false
            var metaUseWarp = false

            if ((!igLocalOk || !waLocalOk) && fallbackUri.isNotBlank()) {
                val igFb = if (!igLocalOk) {
                    Mobile.probeURLThroughFallback("https://www.instagram.com/favicon.ico", fallbackUri, protector, 6500).success
                } else false
                val waFb = if (!waLocalOk) {
                    Mobile.probeURLThroughFallback("https://web.whatsapp.com/", fallbackUri, protector, 6500).success
                } else false

                if (igFb || waFb) {
                    metaUseFallback = true
                    if (!igLocalOk && igFb) igStatus = ServiceStatus.FALLBACK
                    if (!waLocalOk && waFb) waStatus = ServiceStatus.FALLBACK
                    SettingsRepository.appendLog("Meta (IG/WA): включён внешний резервный прокси")
                }
            }

            if (!metaUseFallback && !skipWarpAttempt && (!igLocalOk || !waLocalOk)) {
                onProgress("Подключаем Cloudflare WARP для Instagram…")
                val activeSocksPort = if (probeRunning) probePort else null
                val warpConnected = warpManager.connectTunnel(
                    dns = buildDoHDns(protector),
                    byeDpiPort = activeSocksPort,
                    protector = protector,
                    logger = goLogger
                )
                if (warpConnected) {
                    val igWarp = if (!igLocalOk) {
                        Mobile.probeURLThroughWarp("https://www.instagram.com/favicon.ico", 6500).success
                    } else false
                    val waWarp = if (!waLocalOk) {
                        Mobile.probeURLThroughWarp("https://web.whatsapp.com/", 6500).success
                    } else false

                    if (igWarp || waWarp) {
                        metaUseWarp = true
                        if (!igLocalOk && igWarp) igStatus = ServiceStatus.FALLBACK
                        if (!waLocalOk && waWarp) waStatus = ServiceStatus.FALLBACK
                        SettingsRepository.appendLog("Instagram/Meta: работает через бесплатный Cloudflare WARP+AWG")
                    } else {
                        Mobile.disconnectWarp()
                    }
                }
            }

            if (igStatus == ServiceStatus.FAILED) {
                SettingsRepository.appendLog("Instagram: блок по IP, и WARP заблокирован оператором (можно добавить VLESS прокси)")
            } else {
                SettingsRepository.appendLog("Instagram: $igStatus | WhatsApp: $waStatus")
            }

            return@withContext MetaProbeOutcome(
                waStatus = waStatus,
                igStatus = igStatus,
                metaUseFallback = metaUseFallback,
                metaUseWarp = metaUseWarp
            )
        } finally {
            if (probeRunning) {
                byeDpi.stopProbe(probePort)
            }
        }
    }

    suspend fun pickBestProfile(
        networkKey: String,
        forceRescan: Boolean,
        protector: Protector,
        onProgress: (String) -> Unit
    ): AutoPickResult = withContext(Dispatchers.IO) {
        val settings = repository.getSettings()
        val rawStrategies = repository.getStrategies()

        // 1. Check Telegram WebSocket
        onProgress("Проверяем Telegram…")
        val tgProbe = runCatching { Mobile.probeTelegram(settings.tgCfWorkerUrl, protector) }.getOrNull()
        val tgStatus = when {
            tgProbe == null -> ServiceStatus.FAILED
            tgProbe.success && tgProbe.usedFallback -> ServiceStatus.FALLBACK
            tgProbe.success -> ServiceStatus.OK
            else -> ServiceStatus.FAILED
        }
        val usingTgWorker = tgProbe?.usedFallback == true
        SettingsRepository.appendLog(
            "Telegram WS: ok=${tgProbe?.success} fallback=$usingTgWorker ${tgProbe?.latencyMs}ms ${tgProbe?.error ?: ""}"
        )

        // 2. Run automated TSPU & Hop/TTL network diagnosis (~1.5s)
        onProgress("Диагностика сети и хопов…")
        val diag = runCatching { Mobile.diagnoseYouTube(protector) }.getOrNull()
        if (diag != null && diag.summary.isNotBlank()) {
            SettingsRepository.appendLog(diag.summary)
        }
        val strategies = rawStrategies.map { resolveStrategyWithDiag(it, diag) }

        // 3. Manual strategy override from Expert Mode
        if (!forceRescan && !settings.manualStrategyId.isNullOrBlank()) {
            val manual = strategies.firstOrNull { it.id == settings.manualStrategyId }
            if (manual != null) {
                SettingsRepository.appendLog("Ручной профиль: ${manual.name}")
                val manualProbe = probeStrategy(manual, protector)
                val meta = probeMetaServices(manual, false, false, false, settings.fallbackProxyUri, protector, onProgress)
                if (!meta.metaUseWarp) Mobile.disconnectWarp()
                return@withContext AutoPickResult(
                    strategy = manual,
                    useFallbackProxy = false,
                    metaUseFallback = meta.metaUseFallback,
                    useWarp = false,
                    metaUseWarp = meta.metaUseWarp,
                    youtubeStatus = if (manualProbe.success) ServiceStatus.OK else ServiceStatus.FAILED,
                    telegramStatus = tgStatus,
                    whatsappStatus = meta.waStatus,
                    instagramStatus = meta.igStatus,
                    usingTgWorker = usingTgWorker,
                    latencyMs = manualProbe.latencyMs,
                    diagnosticNote = manualProbe.error
                )
            }
        }

        // 4. Fast path: test cached profile for this network
        if (!forceRescan) {
            val cached = repository.getNetworkProfile(networkKey)
            if (cached != null) {
                if (cached.useFallback && settings.fallbackProxyUri.isNotBlank()) {
                    onProgress("Проверяем резервный канал…")
                    val fbRes = Mobile.probeYouTubeThroughFallback(settings.fallbackProxyUri, protector, 6000)
                    if (fbRes.success) {
                        Mobile.disconnectWarp()
                        val meta = probeMetaServices(null, true, false, false, settings.fallbackProxyUri, protector, onProgress)
                        return@withContext AutoPickResult(
                            strategy = null,
                            useFallbackProxy = true,
                            metaUseFallback = true,
                            useWarp = false,
                            metaUseWarp = false,
                            youtubeStatus = ServiceStatus.FALLBACK,
                            telegramStatus = tgStatus,
                            whatsappStatus = meta.waStatus,
                            instagramStatus = meta.igStatus,
                            usingTgWorker = usingTgWorker,
                            latencyMs = fbRes.latencyMs
                        )
                    }
                } else if (cached.useWarp) {
                    onProgress("Подключаем Cloudflare WARP…")
                    val warpOk = warpManager.connectTunnel(buildDoHDns(protector), null, protector, goLogger)
                    if (warpOk) {
                        val ytWarp = Mobile.probeURLThroughWarp("https://www.youtube.com/generate_204", 6000)
                        if (ytWarp.success) {
                            val meta = probeMetaServices(null, false, true, false, settings.fallbackProxyUri, protector, onProgress)
                            return@withContext AutoPickResult(
                                strategy = null,
                                useFallbackProxy = false,
                                metaUseFallback = false,
                                useWarp = true,
                                metaUseWarp = true,
                                youtubeStatus = ServiceStatus.FALLBACK,
                                telegramStatus = tgStatus,
                                whatsappStatus = meta.waStatus,
                                instagramStatus = meta.igStatus,
                                usingTgWorker = usingTgWorker,
                                latencyMs = ytWarp.latencyMs
                            )
                        }
                    }
                } else {
                    val cachedStrategy = strategies.firstOrNull { it.id == cached.strategyId }
                    if (cachedStrategy != null && (diag == null || diag.tcpReachable)) {
                        onProgress("Проверяем сохранённый профиль…")
                        val probe = probeStrategy(cachedStrategy, protector)
                        if (probe.success) {
                            SettingsRepository.appendLog("Кэш ($networkKey): ${cachedStrategy.name} OK (${probe.latencyMs}ms)")
                            val meta = probeMetaServices(cachedStrategy, false, false, false, settings.fallbackProxyUri, protector, onProgress)
                            if (!meta.metaUseWarp) Mobile.disconnectWarp()
                            return@withContext AutoPickResult(
                                strategy = cachedStrategy,
                                useFallbackProxy = false,
                                metaUseFallback = meta.metaUseFallback,
                                useWarp = false,
                                metaUseWarp = meta.metaUseWarp,
                                youtubeStatus = ServiceStatus.OK,
                                telegramStatus = tgStatus,
                                whatsappStatus = meta.waStatus,
                                instagramStatus = meta.igStatus,
                                usingTgWorker = usingTgWorker,
                                latencyMs = probe.latencyMs
                            )
                        }
                    }
                }
            }
        }

        // 5. Full scan across calibrated strategies (skip if TCP:443 to YouTube IP is completely blocked)
        var lastProbeErr: String? = null
        if (diag == null || diag.tcpReachable) {
            val total = strategies.size
            for ((index, strategy) in strategies.withIndex()) {
                onProgress("Подбираем профиль (${index + 1}/$total)…")
                val res = probeStrategy(strategy, protector)
                lastProbeErr = res.error
                SettingsRepository.appendLog(
                    "Тест [${strategy.name}]: ok=${res.success} ${res.latencyMs}ms ${res.error ?: ""}"
                )
                if (res.success) {
                    val meta = probeMetaServices(strategy, false, false, false, settings.fallbackProxyUri, protector, onProgress)
                    if (!meta.metaUseWarp) Mobile.disconnectWarp()
                    repository.saveNetworkProfile(
                        networkKey,
                        NetworkProfileRecord(
                            strategyId = strategy.id,
                            useFallback = false,
                            metaUseFallback = meta.metaUseFallback,
                            useWarp = false,
                            metaUseWarp = meta.metaUseWarp,
                            latencyMs = res.latencyMs,
                            verifiedAtEpochMs = System.currentTimeMillis()
                        )
                    )
                    return@withContext AutoPickResult(
                        strategy = strategy,
                        useFallbackProxy = false,
                        metaUseFallback = meta.metaUseFallback,
                        useWarp = false,
                        metaUseWarp = meta.metaUseWarp,
                        youtubeStatus = ServiceStatus.OK,
                        telegramStatus = tgStatus,
                        whatsappStatus = meta.waStatus,
                        instagramStatus = meta.igStatus,
                        usingTgWorker = usingTgWorker,
                        latencyMs = res.latencyMs
                    )
                }
            }
        } else {
            lastProbeErr = "IP YouTube заблокирован на уровне TCP"
        }

        // 6. Refresh remote catalog if forced
        if (forceRescan) {
            refreshRemoteStrategiesIfPossible()
        }

        // 7. Optional manual external fallback proxy (SOCKS5 / HTTPS / VLESS-WS)
        if (settings.fallbackProxyUri.isNotBlank()) {
            onProgress("Подключаем резервный канал…")
            val fbRes = Mobile.probeYouTubeThroughFallback(settings.fallbackProxyUri, protector, 8000)
            SettingsRepository.appendLog("Фолбэк YouTube: ok=${fbRes.success} ${fbRes.latencyMs}ms ${fbRes.error ?: ""}")
            if (fbRes.success) {
                Mobile.disconnectWarp()
                val meta = probeMetaServices(null, true, false, false, settings.fallbackProxyUri, protector, onProgress)
                repository.saveNetworkProfile(
                    networkKey,
                    NetworkProfileRecord(
                        strategyId = "fallback",
                        useFallback = true,
                        metaUseFallback = true,
                        useWarp = false,
                        metaUseWarp = false,
                        latencyMs = fbRes.latencyMs,
                        verifiedAtEpochMs = System.currentTimeMillis()
                    )
                )
                return@withContext AutoPickResult(
                    strategy = null,
                    useFallbackProxy = true,
                    metaUseFallback = true,
                    useWarp = false,
                    metaUseWarp = false,
                    youtubeStatus = ServiceStatus.FALLBACK,
                    telegramStatus = tgStatus,
                    whatsappStatus = meta.waStatus,
                    instagramStatus = meta.igStatus,
                    usingTgWorker = usingTgWorker,
                    latencyMs = fbRes.latencyMs
                )
            }
            lastProbeErr = fbRes.error
        }

        // 8. Zero-config embedded Cloudflare WARP + AmneziaWG fallback for both YouTube & Instagram!
        onProgress("Подключаем бесплатный Cloudflare WARP…")
        val defaultStrategy = strategies.firstOrNull()
        var ytViaWarp = false
        var warpLatency = 0L
        val warpConnected = warpManager.connectTunnel(buildDoHDns(protector), null, protector, goLogger)
        if (warpConnected) {
            val ytW = Mobile.probeURLThroughWarp("https://www.youtube.com/generate_204", 6500)
            if (ytW.success) {
                ytViaWarp = true
                warpLatency = ytW.latencyMs
                SettingsRepository.appendLog("YouTube: работает через бесплатный Cloudflare WARP+AWG (${warpLatency}ms)")
            }
        }

        if (ytViaWarp) {
            val meta = probeMetaServices(null, false, true, false, settings.fallbackProxyUri, protector, onProgress)
            repository.saveNetworkProfile(
                networkKey,
                NetworkProfileRecord(
                    strategyId = "warp",
                    useFallback = false,
                    metaUseFallback = false,
                    useWarp = true,
                    metaUseWarp = true,
                    latencyMs = warpLatency,
                    verifiedAtEpochMs = System.currentTimeMillis()
                )
            )
            return@withContext AutoPickResult(
                strategy = null,
                useFallbackProxy = false,
                metaUseFallback = false,
                useWarp = true,
                metaUseWarp = true,
                youtubeStatus = ServiceStatus.FALLBACK,
                telegramStatus = tgStatus,
                whatsappStatus = meta.waStatus,
                instagramStatus = meta.igStatus,
                usingTgWorker = usingTgWorker,
                latencyMs = warpLatency
            )
        }

        // Don't re-try WARP a second time in probeMetaServices since warpConnected already failed!
        val meta = probeMetaServices(defaultStrategy, false, false, skipWarpAttempt = !warpConnected, settings.fallbackProxyUri, protector, onProgress)
        if (!meta.metaUseWarp) Mobile.disconnectWarp()
        AutoPickResult(
            strategy = defaultStrategy,
            useFallbackProxy = false,
            metaUseFallback = meta.metaUseFallback,
            useWarp = false,
            metaUseWarp = meta.metaUseWarp,
            youtubeStatus = ServiceStatus.FAILED,
            telegramStatus = tgStatus,
            whatsappStatus = meta.waStatus,
            instagramStatus = meta.igStatus,
            usingTgWorker = usingTgWorker,
            latencyMs = 0,
            diagnosticNote = lastProbeErr ?: tgProbe?.error
        )
    }

    private suspend fun probeStrategy(strategy: DpiStrategy, protector: Protector): SocksProbeOutcome {
        val port = byeDpi.nextProbePort()
        return try {
            val started = byeDpi.startProbe(strategy.args, port)
            if (!started) {
                SocksProbeOutcome(success = false, error = "ByeDPI не запустился на порту $port")
            } else {
                probeYouTubeViaLocalSocks(port, protector)
            }
        } finally {
            byeDpi.stopProbe(port)
        }
    }
}
