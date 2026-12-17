package com.dotproxy.app.engine

import android.content.Context
import com.dotproxy.app.data.DpiStrategy
import com.dotproxy.app.data.NetworkProfileRecord
import com.dotproxy.app.data.ServiceStatus
import com.dotproxy.app.data.SettingsRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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

/**
 * Automates strategy selection, remote strategies.json refresh, DoH-protected probing
 * for YouTube, Telegram, WhatsApp, and Instagram, and network-aware caching.
 */
class AutoPickerEngine(
    private val context: Context,
    private val repository: SettingsRepository,
    private val byeDpi: ByeDpiController
) {
    private val httpClient = OkHttpClient.Builder()
        .connectTimeout(8, TimeUnit.SECONDS)
        .readTimeout(8, TimeUnit.SECONDS)
        .build()

    private val dohCache = ConcurrentHashMap<String, List<InetAddress>>()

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

    private fun buildSocksClient(port: Int?, protector: Protector?, timeoutMs: Long = 4500): OkHttpClient {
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
            val req = Request.Builder().url(url).header("User-Agent", "DotProxy/1.1.0").build()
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
        val probeClient = buildSocksClient(port, protector, timeoutMs = 4500)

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

    /**
     * Probes WhatsApp & Instagram through local ByeDPI (+ DoH) first, and automatically
     * activates selective Meta fallback routing if Instagram is IP-blocked by the ISP
     * and a fallback proxy URI is configured.
     */
    private suspend fun probeMetaServices(
        selectedStrategy: DpiStrategy?,
        globalFallback: Boolean,
        fallbackUri: String,
        protector: Protector,
        onProgress: (String) -> Unit
    ): Triple<ServiceStatus, ServiceStatus, Boolean> = withContext(Dispatchers.IO) {
        onProgress("Проверяем WhatsApp и Instagram…")

        if (globalFallback && fallbackUri.isNotBlank()) {
            val waFb = Mobile.probeURLThroughFallback("https://web.whatsapp.com/", fallbackUri, protector, 6000)
            val igFb = Mobile.probeURLThroughFallback("https://www.instagram.com/favicon.ico", fallbackUri, protector, 6000)
            return@withContext Triple(
                if (waFb.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                if (igFb.success) ServiceStatus.FALLBACK else ServiceStatus.FAILED,
                true
            )
        }

        var waLocalOk = false
        var igLocalOk = false

        if (selectedStrategy != null) {
            try {
                if (byeDpi.startProbe(selectedStrategy.args, ByeDpiProcessService.PROBE_PORT)) {
                    val socksClient = buildSocksClient(ByeDpiProcessService.PROBE_PORT, protector, timeoutMs = 4000)
                    waLocalOk = requestWithWarmup(socksClient, "https://web.whatsapp.com/", attempts = 2).isSuccess
                    igLocalOk = requestWithWarmup(socksClient, "https://www.instagram.com/favicon.ico", attempts = 2).isSuccess
                }
            } finally {
                byeDpi.stopProbe()
            }
        }

        // Also check direct DoH for WhatsApp in case WhatsApp works directly without DPI
        if (!waLocalOk) {
            val directClient = buildSocksClient(port = null, protector = protector, timeoutMs = 3500)
            waLocalOk = requestWithWarmup(directClient, "https://web.whatsapp.com/", attempts = 1).isSuccess
        }

        var waStatus = if (waLocalOk) ServiceStatus.OK else ServiceStatus.FAILED
        var igStatus = if (igLocalOk) ServiceStatus.OK else ServiceStatus.FAILED
        var metaUseFallback = false

        // If Instagram (or WhatsApp) failed locally (ISP IP-ban on Meta subnets), test selective fallback proxy!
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
                SettingsRepository.appendLog("Meta (IG/WA): включён выборочный маршрут через резервный прокси")
            }
        }

        if (igStatus == ServiceStatus.FAILED) {
            SettingsRepository.appendLog("Instagram: блок по IP у провайдера (для IG нужен резервный прокси в Режиме эксперта)")
        } else {
            SettingsRepository.appendLog("Instagram: $igStatus | WhatsApp: $waStatus")
        }

        Triple(waStatus, igStatus, metaUseFallback)
    }

    suspend fun pickBestProfile(
        networkKey: String,
        forceRescan: Boolean,
        protector: Protector,
        onProgress: (String) -> Unit
    ): AutoPickResult = withContext(Dispatchers.IO) {
        val settings = repository.getSettings()
        val strategies = repository.getStrategies()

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

        // 2. Manual strategy override from Expert Mode
        if (!forceRescan && !settings.manualStrategyId.isNullOrBlank()) {
            val manual = strategies.firstOrNull { it.id == settings.manualStrategyId }
            if (manual != null) {
                SettingsRepository.appendLog("Ручной профиль: ${manual.name}")
                val manualProbe = probeStrategy(manual, protector)
                val (waSt, igSt, metaFb) = probeMetaServices(manual, false, settings.fallbackProxyUri, protector, onProgress)
                return@withContext AutoPickResult(
                    strategy = manual,
                    useFallbackProxy = false,
                    metaUseFallback = metaFb,
                    youtubeStatus = if (manualProbe.success) ServiceStatus.OK else ServiceStatus.FAILED,
                    telegramStatus = tgStatus,
                    whatsappStatus = waSt,
                    instagramStatus = igSt,
                    usingTgWorker = usingTgWorker,
                    latencyMs = manualProbe.latencyMs,
                    diagnosticNote = manualProbe.error
                )
            }
        }

        // 3. Fast path: test cached profile for this network
        if (!forceRescan) {
            val cached = repository.getNetworkProfile(networkKey)
            if (cached != null) {
                if (cached.useFallback && settings.fallbackProxyUri.isNotBlank()) {
                    onProgress("Проверяем резервный канал…")
                    val fbRes = Mobile.probeYouTubeThroughFallback(settings.fallbackProxyUri, protector, 6000)
                    if (fbRes.success) {
                        SettingsRepository.appendLog("Кэш ($networkKey): резервный прокси OK (${fbRes.latencyMs}ms)")
                        val (waSt, igSt, _) = probeMetaServices(null, true, settings.fallbackProxyUri, protector, onProgress)
                        return@withContext AutoPickResult(
                            strategy = null,
                            useFallbackProxy = true,
                            metaUseFallback = true,
                            youtubeStatus = ServiceStatus.FALLBACK,
                            telegramStatus = tgStatus,
                            whatsappStatus = waSt,
                            instagramStatus = igSt,
                            usingTgWorker = usingTgWorker,
                            latencyMs = fbRes.latencyMs
                        )
                    }
                } else {
                    val cachedStrategy = strategies.firstOrNull { it.id == cached.strategyId }
                    if (cachedStrategy != null) {
                        onProgress("Проверяем сохранённый профиль…")
                        val probe = probeStrategy(cachedStrategy, protector)
                        if (probe.success) {
                            SettingsRepository.appendLog("Кэш ($networkKey): ${cachedStrategy.name} OK (${probe.latencyMs}ms)")
                            val (waSt, igSt, metaFb) = probeMetaServices(cachedStrategy, false, settings.fallbackProxyUri, protector, onProgress)
                            return@withContext AutoPickResult(
                                strategy = cachedStrategy,
                                useFallbackProxy = false,
                                metaUseFallback = metaFb,
                                youtubeStatus = ServiceStatus.OK,
                                telegramStatus = tgStatus,
                                whatsappStatus = waSt,
                                instagramStatus = igSt,
                                usingTgWorker = usingTgWorker,
                                latencyMs = probe.latencyMs
                            )
                        }
                    }
                }
            }
        }

        // 4. Full scan across curated ByeByeDPI strategies for YouTube
        val total = strategies.size
        var lastProbeErr: String? = null
        for ((index, strategy) in strategies.withIndex()) {
            onProgress("Подбираем профиль (${index + 1}/$total)…")
            val res = probeStrategy(strategy, protector)
            lastProbeErr = res.error
            SettingsRepository.appendLog(
                "Тест [${strategy.name}]: ok=${res.success} ${res.latencyMs}ms ${res.error ?: ""}"
            )
            if (res.success) {
                val (waSt, igSt, metaFb) = probeMetaServices(strategy, false, settings.fallbackProxyUri, protector, onProgress)
                repository.saveNetworkProfile(
                    networkKey,
                    NetworkProfileRecord(
                        strategyId = strategy.id,
                        useFallback = false,
                        metaUseFallback = metaFb,
                        latencyMs = res.latencyMs,
                        verifiedAtEpochMs = System.currentTimeMillis()
                    )
                )
                return@withContext AutoPickResult(
                    strategy = strategy,
                    useFallbackProxy = false,
                    metaUseFallback = metaFb,
                    youtubeStatus = ServiceStatus.OK,
                    telegramStatus = tgStatus,
                    whatsappStatus = waSt,
                    instagramStatus = igSt,
                    usingTgWorker = usingTgWorker,
                    latencyMs = res.latencyMs
                )
            }
        }

        // 5. Refresh remote catalog if forced
        if (forceRescan) {
            refreshRemoteStrategiesIfPossible()
        }

        // 6. Optional external fallback proxy (SOCKS5 / HTTPS / VLESS-WS)
        if (settings.fallbackProxyUri.isNotBlank()) {
            onProgress("Подключаем резервный канал…")
            val fbRes = Mobile.probeYouTubeThroughFallback(settings.fallbackProxyUri, protector, 8000)
            SettingsRepository.appendLog("Фолбэк YouTube: ok=${fbRes.success} ${fbRes.latencyMs}ms ${fbRes.error ?: ""}")
            if (fbRes.success) {
                val (waSt, igSt, _) = probeMetaServices(null, true, settings.fallbackProxyUri, protector, onProgress)
                repository.saveNetworkProfile(
                    networkKey,
                    NetworkProfileRecord(
                        strategyId = "fallback",
                        useFallback = true,
                        metaUseFallback = true,
                        latencyMs = fbRes.latencyMs,
                        verifiedAtEpochMs = System.currentTimeMillis()
                    )
                )
                return@withContext AutoPickResult(
                    strategy = null,
                    useFallbackProxy = true,
                    metaUseFallback = true,
                    youtubeStatus = ServiceStatus.FALLBACK,
                    telegramStatus = tgStatus,
                    whatsappStatus = waSt,
                    instagramStatus = igSt,
                    usingTgWorker = usingTgWorker,
                    latencyMs = fbRes.latencyMs
                )
            }
            lastProbeErr = fbRes.error
        }

        val defaultStrategy = strategies.firstOrNull()
        val (waSt, igSt, metaFb) = probeMetaServices(defaultStrategy, false, settings.fallbackProxyUri, protector, onProgress)
        AutoPickResult(
            strategy = defaultStrategy,
            useFallbackProxy = false,
            metaUseFallback = metaFb,
            youtubeStatus = ServiceStatus.FAILED,
            telegramStatus = tgStatus,
            whatsappStatus = waSt,
            instagramStatus = igSt,
            usingTgWorker = usingTgWorker,
            latencyMs = 0,
            diagnosticNote = lastProbeErr ?: tgProbe?.error
        )
    }

    private suspend fun probeStrategy(strategy: DpiStrategy, protector: Protector): SocksProbeOutcome {
        return try {
            val started = byeDpi.startProbe(strategy.args, ByeDpiProcessService.PROBE_PORT)
            if (!started) {
                SocksProbeOutcome(success = false, error = "ByeDPI не запустился на порту ${ByeDpiProcessService.PROBE_PORT}")
            } else {
                probeYouTubeViaLocalSocks(ByeDpiProcessService.PROBE_PORT, protector)
            }
        } finally {
            byeDpi.stopProbe()
        }
    }
}
