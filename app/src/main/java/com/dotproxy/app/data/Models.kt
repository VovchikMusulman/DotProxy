package com.dotproxy.app.data

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

enum class ConnectionState {
    DISCONNECTED,
    PROBING,
    CONNECTING,
    CONNECTED,
    ERROR
}

enum class ServiceStatus {
    UNKNOWN,
    CHECKING,
    OK,
    FALLBACK,
    FAILED
}

enum class ParticleShape {
    SQUARES,
    CIRCLES,
    MIXED
}

@Serializable
data class DpiStrategy(
    val id: String,
    val name: String,
    val priority: Int = 10,
    @SerialName("drop_quic") val dropQuic: Boolean = true,
    val args: List<String>
)

@Serializable
data class StrategyCatalog(
    val version: Int = 2,
    @SerialName("updated_at") val updatedAt: String = "",
    val description: String = "",
    val strategies: List<DpiStrategy> = emptyList()
)

@Serializable
data class WarpCredentials(
    val privateKey: String,
    val peerPublicKey: String,
    val clientId: String,
    val localAddressV4: String = "172.16.0.2",
    val preferredEndpoint: String = ""
)

@Serializable
data class NetworkProfileRecord(
    val strategyId: String,
    val useFallback: Boolean = false,
    val metaUseFallback: Boolean = false,
    val useWarp: Boolean = false,
    val metaUseWarp: Boolean = false,
    val latencyMs: Long = 0,
    val verifiedAtEpochMs: Long = 0
)

data class AppSettings(
    val autoStartOnBoot: Boolean = true,
    val lastEnabled: Boolean = false,
    val particleShape: ParticleShape = ParticleShape.SQUARES,
    val tgCfWorkerUrl: String = "",
    val fallbackProxyUri: String = "",
    val remoteStrategiesUrl: String = DEFAULT_STRATEGIES_URL,
    val githubReleasesRepo: String = DEFAULT_GITHUB_REPO,
    val allowedPackages: Set<String> = DEFAULT_TARGET_PACKAGES,
    val manualStrategyId: String? = null // null = full automatic mode
) {
    companion object {
        const val DEFAULT_STRATEGIES_URL =
            "https://raw.githubusercontent.com/VovchikMusulman/DotProxy/main/strategies.json"
        const val DEFAULT_GITHUB_REPO = "VovchikMusulman/DotProxy"

        val META_PACKAGES: Set<String> = setOf(
            // WhatsApp
            "com.whatsapp",
            "com.whatsapp.w4b",
            // Instagram & Threads
            "com.instagram.android",
            "com.instagram.lite",
            "com.instagram.barcelona"
        )

        val DEFAULT_TARGET_PACKAGES: Set<String> = setOf(
            // YouTube & Android TV YouTube clients
            "com.google.android.youtube",
            "com.google.android.youtube.tv",
            "com.google.android.youtube.tvmusic",
            "com.google.android.apps.youtube.music",
            "com.teamsmart.videomanager.tv",   // SmartTube
            "com.liskovsoft.smarttubetv.beta", // SmartTube Beta
            "com.liskovsoft.smarttubetv",
            "app.revanced.android.youtube",
            // Telegram clients
            "org.telegram.messenger",
            "org.telegram.messenger.web",
            "org.thunderdog.challegram",       // Telegram X
            "org.telegram.plus",               // Plus Messenger
            "tw.nekomimi.nekogram",            // Nekogram
            "com.radolyn.ayugram",             // AyuGram
            "xyz.nextalone.nagram",            // Nagram
            // Browsers (phone & Android TV)
            "com.android.chrome",
            "org.mozilla.firefox",
            "com.microsoft.emmx",
            "com.brave.browser",
            "com.opera.browser",
            "com.sec.android.app.sbrowser",
            "com.phlox.tvwebbrowser"           // TV Bro
        ) + META_PACKAGES
    }
}

data class RuntimeSnapshot(
    val state: ConnectionState = ConnectionState.DISCONNECTED,
    val statusText: String = "Отключено",
    val youtubeStatus: ServiceStatus = ServiceStatus.UNKNOWN,
    val telegramStatus: ServiceStatus = ServiceStatus.UNKNOWN,
    val whatsappStatus: ServiceStatus = ServiceStatus.UNKNOWN,
    val instagramStatus: ServiceStatus = ServiceStatus.UNKNOWN,
    val activeStrategyName: String = "",
    val activeNetworkKey: String = "",
    val usingFallbackProxy: Boolean = false,
    val metaUsingFallback: Boolean = false,
    val usingWarp: Boolean = false,
    val metaUsingWarp: Boolean = false,
    val usingTgWorker: Boolean = false,
    val lastError: String? = null
)
