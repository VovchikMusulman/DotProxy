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
import java.util.concurrent.TimeUnit

data class AutoPickResult(
    val strategy: DpiStrategy?,
    val useFallbackProxy: Boolean,
    val youtubeStatus: ServiceStatus,
    val telegramStatus: ServiceStatus,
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
 * Automates strategy selection, remote strategies.json refresh, real YouTube/googlevideo
 * & Telegram WebSocket probing, and network-aware caching.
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

    /**
     * Quietly fetches fresh strategies.json from remote URL if reachable.
     */
    suspend fun refreshRemoteStrategiesIfPossible(): Boolean = withContext(Dispatchers.IO) {
        val url = repository.getSettings().remoteStrategiesUrl
        if (url.isBlank()) return@withContext false
        runCatching {
            val req = Request.Builder().url(url).header("User-Agent", "DotProxy/1.0.1").build()
            httpClient.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use false
                val body = resp.body?.string() ?: return@use false
                val saved = repository.saveRemoteCatalog(body)
                if (saved) SettingsRepository.appendLog("Обновлена база стратегий (remote)")
                saved
            }
        }.getOrDefault(false)
    }

    /**
     * Probes YouTube + ytimg + googlevideo through a local ByeDPI SOCKS5 port using
     * Android's native DNS & BoringSSL stack, with 2 attempts per host so ByeDPI `-At,r,s,c`
     * auto-detection triggers on attempt 1 and applies desync on attempt 2.
     */
    suspend fun probeYouTubeViaLocalSocks(port: Int): SocksProbeOutcome = withContext(Dispatchers.IO) {
        val start = System.currentTimeMillis()
        val proxy = Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", port))
        val ipv4OnlyDns = object : Dns {
            override fun lookup(hostname: String): List<InetAddress> {
                val all = Dns.SYSTEM.lookup(hostname)
                val v4 = all.filterIsInstance<Inet4Address>()
                return v4.ifEmpty { all }
            }
        }
        val probeClient = OkHttpClient.Builder()
            .proxy(proxy)
            .dns(ipv4OnlyDns)
            .connectTimeout(4500, TimeUnit.MILLISECONDS)
            .readTimeout(4500, TimeUnit.MILLISECONDS)
            .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
            .retryOnConnectionFailure(false)
            .followRedirects(true)
            .build()

        fun requestWithWarmup(url: String, minBytes: Long = 0): Result<Long> {
            var lastErr: Throwable? = null
            for (attempt in 1..2) {
                try {
                    val req = Request.Builder()
                        .url(url)
                        .header("User-Agent", "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 Chrome/131.0.0.0")
                        .header("Connection", "close")
                        .build()
                    probeClient.newCall(req).execute().use { resp ->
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

        // 1. youtube.com/generate_204
        val r1 = requestWithWarmup("https://www.youtube.com/generate_204")
        if (r1.isFailure) {
            return@withContext SocksProbeOutcome(
                success = false,
                error = "youtube.com: ${r1.exceptionOrNull()?.message}"
            )
        }

        // 2. i.ytimg.com thumbnail download
        val r2 = requestWithWarmup("https://i.ytimg.com/vi/dQw4w9WgXcQ/hqdefault.jpg", minBytes = 1024)
        if (r2.isFailure) {
            return@withContext SocksProbeOutcome(
                success = false,
                error = "ytimg: ${r2.exceptionOrNull()?.message}"
            )
        }

        // 3. googlevideo.com TLS + HTTP response check
        val r3 = requestWithWarmup("https://manifest.googlevideo.com/api/manifest/dash/")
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

    suspend fun pickBestProfile(
        networkKey: String,
        forceRescan: Boolean,
        protector: Protector,
        onProgress: (String) -> Unit
    ): AutoPickResult = withContext(Dispatchers.IO) {
        val settings = repository.getSettings()
        val strategies = repository.getStrategies()

        // 1. Check Telegram WebSocket (direct fronted IP -> CF Worker -> built-in CF Proxy pool)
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
                val manualProbe = probeStrategy(manual)
                return@withContext AutoPickResult(
                    strategy = manual,
                    useFallbackProxy = false,
                    youtubeStatus = if (manualProbe.success) ServiceStatus.OK else ServiceStatus.FAILED,
                    telegramStatus = tgStatus,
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
                        return@withContext AutoPickResult(
                            strategy = null,
                            useFallbackProxy = true,
                            youtubeStatus = ServiceStatus.FALLBACK,
                            telegramStatus = tgStatus,
                            usingTgWorker = usingTgWorker,
                            latencyMs = fbRes.latencyMs
                        )
                    }
                } else {
                    val cachedStrategy = strategies.firstOrNull { it.id == cached.strategyId }
                    if (cachedStrategy != null) {
                        onProgress("Проверяем сохранённый профиль…")
                        val probe = probeStrategy(cachedStrategy)
                        if (probe.success) {
                            SettingsRepository.appendLog("Кэш ($networkKey): ${cachedStrategy.name} OK (${probe.latencyMs}ms)")
                            return@withContext AutoPickResult(
                                strategy = cachedStrategy,
                                useFallbackProxy = false,
                                youtubeStatus = ServiceStatus.OK,
                                telegramStatus = tgStatus,
                                usingTgWorker = usingTgWorker,
                                latencyMs = probe.latencyMs
                            )
                        }
                    }
                }
            }
        }

        // 4. Full scan across curated ByeByeDPI strategies
        val total = strategies.size
        var lastProbeErr: String? = null
        for ((index, strategy) in strategies.withIndex()) {
            onProgress("Подбираем профиль (${index + 1}/$total)…")
            val res = probeStrategy(strategy)
            lastProbeErr = res.error
            SettingsRepository.appendLog(
                "Тест [${strategy.name}]: ok=${res.success} ${res.latencyMs}ms ${res.error ?: ""}"
            )
            if (res.success) {
                repository.saveNetworkProfile(
                    networkKey,
                    NetworkProfileRecord(
                        strategyId = strategy.id,
                        useFallback = false,
                        latencyMs = res.latencyMs,
                        verifiedAtEpochMs = System.currentTimeMillis()
                    )
                )
                return@withContext AutoPickResult(
                    strategy = strategy,
                    useFallbackProxy = false,
                    youtubeStatus = ServiceStatus.OK,
                    telegramStatus = tgStatus,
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
                repository.saveNetworkProfile(
                    networkKey,
                    NetworkProfileRecord(
                        strategyId = "fallback",
                        useFallback = true,
                        latencyMs = fbRes.latencyMs,
                        verifiedAtEpochMs = System.currentTimeMillis()
                    )
                )
                return@withContext AutoPickResult(
                    strategy = null,
                    useFallbackProxy = true,
                    youtubeStatus = ServiceStatus.FALLBACK,
                    telegramStatus = tgStatus,
                    usingTgWorker = usingTgWorker,
                    latencyMs = fbRes.latencyMs
                )
            }
            lastProbeErr = fbRes.error
        }

        val defaultStrategy = strategies.firstOrNull()
        AutoPickResult(
            strategy = defaultStrategy,
            useFallbackProxy = false,
            youtubeStatus = ServiceStatus.FAILED,
            telegramStatus = tgStatus,
            usingTgWorker = usingTgWorker,
            latencyMs = 0,
            diagnosticNote = lastProbeErr ?: tgProbe?.error
        )
    }

    private suspend fun probeStrategy(strategy: DpiStrategy): SocksProbeOutcome {
        return try {
            val started = byeDpi.startProbe(strategy.args, ByeDpiProcessService.PROBE_PORT)
            if (!started) {
                SocksProbeOutcome(success = false, error = "ByeDPI не запустился на порту ${ByeDpiProcessService.PROBE_PORT}")
            } else {
                probeYouTubeViaLocalSocks(ByeDpiProcessService.PROBE_PORT)
            }
        } finally {
            byeDpi.stopProbe()
        }
    }
}
