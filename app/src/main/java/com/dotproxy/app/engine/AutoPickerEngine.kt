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
import okhttp3.OkHttpClient
import okhttp3.Request
import java.util.concurrent.TimeUnit

data class AutoPickResult(
    val strategy: DpiStrategy?,
    val useFallbackProxy: Boolean,
    val youtubeStatus: ServiceStatus,
    val telegramStatus: ServiceStatus,
    val usingTgWorker: Boolean,
    val latencyMs: Long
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
            val req = Request.Builder().url(url).header("User-Agent", "DotProxy/1.0").build()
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
     * Picks the best working profile for the current network:
     * 1. Probes Telegram WebSocket (+ CF Worker fallback).
     * 2. If manual strategy is set in Expert Mode, uses it.
     * 3. Checks cached strategy for current networkKey first (fast path ~1-2s).
     * 4. Otherwise iterates curated strategies in isolated :dpiprobe process, testing
     *    real youtube.com + ytimg + googlevideo connectivity.
     * 5. If all local DPI strategies fail and fallbackProxyUri is configured, tests fallback proxy.
     */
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
            "Telegram WS: ok=${tgProbe?.success} worker=$usingTgWorker latency=${tgProbe?.latencyMs}ms ${tgProbe?.error ?: ""}"
        )

        // 2. Manual strategy override from Expert Mode
        if (!forceRescan && !settings.manualStrategyId.isNullOrBlank()) {
            val manual = strategies.firstOrNull { it.id == settings.manualStrategyId }
            if (manual != null) {
                SettingsRepository.appendLog("Ручной профиль: ${manual.name}")
                return@withContext AutoPickResult(
                    strategy = manual,
                    useFallbackProxy = false,
                    youtubeStatus = ServiceStatus.OK,
                    telegramStatus = tgStatus,
                    usingTgWorker = usingTgWorker,
                    latencyMs = 0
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
                        SettingsRepository.appendLog("Кэш ($networkKey): резервный прокси работает (${fbRes.latencyMs}ms)")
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

        // 4. Full scan across curated DPI strategies
        val total = strategies.size
        for ((index, strategy) in strategies.withIndex()) {
            onProgress("Подбираем профиль (${index + 1}/$total)…")
            val res = probeStrategy(strategy)
            SettingsRepository.appendLog(
                "Тест [${strategy.name}]: ok=${res.success} ${res.latencyMs}ms bytes=${res.bytesRead} ${res.error ?: ""}"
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

        // 5. All local DPI strategies failed -> try remote catalog refresh once if forced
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
        }

        // Fallback to first strategy even if YouTube probe failed (Telegram WS still works!)
        val defaultStrategy = strategies.firstOrNull()
        AutoPickResult(
            strategy = defaultStrategy,
            useFallbackProxy = false,
            youtubeStatus = ServiceStatus.FAILED,
            telegramStatus = tgStatus,
            usingTgWorker = usingTgWorker,
            latencyMs = 0
        )
    }

    private suspend fun probeStrategy(strategy: DpiStrategy): mobile.ProbeResult {
        return try {
            val started = byeDpi.startProbe(strategy.args, ByeDpiProcessService.PROBE_PORT)
            if (!started) {
                mobile.ProbeResult().apply {
                    success = false
                    error = "ByeDPI probe port failed to bind"
                }
            } else {
                Mobile.probeYouTubeThroughSocks("127.0.0.1:${ByeDpiProcessService.PROBE_PORT}", 5500)
            }
        } finally {
            byeDpi.stopProbe()
        }
    }
}
