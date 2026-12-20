package com.dotproxy.app.data

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.dotproxy.app.updater.UpdateInfo
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "dotproxy_prefs")

class SettingsRepository(private val context: Context) {

    private val json = Json { ignoreUnknownKeys = true; prettyPrint = false }

    private object Keys {
        val AUTO_START = booleanPreferencesKey("auto_start_boot")
        val LAST_ENABLED = booleanPreferencesKey("last_enabled")
        val PARTICLE_SHAPE = stringPreferencesKey("particle_shape")
        val TG_CF_WORKER = stringPreferencesKey("tg_cf_worker_url")
        val FALLBACK_URI = stringPreferencesKey("fallback_proxy_uri")
        val REMOTE_STRATEGIES_URL = stringPreferencesKey("remote_strategies_url")
        val GITHUB_REPO = stringPreferencesKey("github_releases_repo")
        val ALLOWED_PACKAGES = stringSetPreferencesKey("allowed_packages")
        val MANUAL_STRATEGY_ID = stringPreferencesKey("manual_strategy_id")
        val NETWORK_CACHE_JSON = stringPreferencesKey("network_cache_json")
        val CACHED_CATALOG_JSON = stringPreferencesKey("cached_catalog_json")
        val WARP_CREDENTIALS_JSON = stringPreferencesKey("warp_credentials_json")
    }

    val settingsFlow: Flow<AppSettings> = context.dataStore.data.map { prefs ->
        AppSettings(
            autoStartOnBoot = prefs[Keys.AUTO_START] ?: true,
            lastEnabled = prefs[Keys.LAST_ENABLED] ?: false,
            particleShape = prefs[Keys.PARTICLE_SHAPE]?.let {
                runCatching { ParticleShape.valueOf(it) }.getOrDefault(ParticleShape.SQUARES)
            } ?: ParticleShape.SQUARES,
            tgCfWorkerUrl = prefs[Keys.TG_CF_WORKER] ?: "",
            fallbackProxyUri = prefs[Keys.FALLBACK_URI] ?: "",
            remoteStrategiesUrl = prefs[Keys.REMOTE_STRATEGIES_URL] ?: AppSettings.DEFAULT_STRATEGIES_URL,
            githubReleasesRepo = prefs[Keys.GITHUB_REPO] ?: AppSettings.DEFAULT_GITHUB_REPO,
            allowedPackages = (prefs[Keys.ALLOWED_PACKAGES] ?: AppSettings.DEFAULT_TARGET_PACKAGES) + AppSettings.META_PACKAGES,
            manualStrategyId = prefs[Keys.MANUAL_STRATEGY_ID]?.ifBlank { null }
        )
    }

    suspend fun getSettings(): AppSettings = settingsFlow.first()

    suspend fun setLastEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.LAST_ENABLED] = enabled }
    }

    suspend fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val current = getSettings()
        val updated = transform(current)
        context.dataStore.edit { prefs ->
            prefs[Keys.AUTO_START] = updated.autoStartOnBoot
            prefs[Keys.PARTICLE_SHAPE] = updated.particleShape.name
            prefs[Keys.TG_CF_WORKER] = updated.tgCfWorkerUrl.trim()
            prefs[Keys.FALLBACK_URI] = updated.fallbackProxyUri.trim()
            prefs[Keys.REMOTE_STRATEGIES_URL] = updated.remoteStrategiesUrl.trim()
                .ifBlank { AppSettings.DEFAULT_STRATEGIES_URL }
            prefs[Keys.GITHUB_REPO] = updated.githubReleasesRepo.trim()
                .ifBlank { AppSettings.DEFAULT_GITHUB_REPO }
            prefs[Keys.ALLOWED_PACKAGES] = updated.allowedPackages
            if (updated.manualStrategyId.isNullOrBlank()) {
                prefs.remove(Keys.MANUAL_STRATEGY_ID)
            } else {
                prefs[Keys.MANUAL_STRATEGY_ID] = updated.manualStrategyId
            }
        }
    }

    suspend fun getNetworkProfile(networkKey: String): NetworkProfileRecord? {
        val raw = context.dataStore.data.first()[Keys.NETWORK_CACHE_JSON] ?: return null
        val map = runCatching {
            json.decodeFromString<Map<String, NetworkProfileRecord>>(raw)
        }.getOrNull() ?: return null
        return map[networkKey]
    }

    suspend fun saveNetworkProfile(networkKey: String, record: NetworkProfileRecord) {
        context.dataStore.edit { prefs ->
            val raw = prefs[Keys.NETWORK_CACHE_JSON]
            val current = raw?.let {
                runCatching { json.decodeFromString<Map<String, NetworkProfileRecord>>(it) }.getOrNull()
            }?.toMutableMap() ?: mutableMapOf()
            current[networkKey] = record
            prefs[Keys.NETWORK_CACHE_JSON] = json.encodeToString(current)
        }
    }

    suspend fun clearNetworkCache() {
        context.dataStore.edit { it.remove(Keys.NETWORK_CACHE_JSON) }
    }

    suspend fun getWarpCredentials(): WarpCredentials? {
        val raw = context.dataStore.data.first()[Keys.WARP_CREDENTIALS_JSON] ?: return null
        return runCatching { json.decodeFromString<WarpCredentials>(raw) }.getOrNull()
    }

    suspend fun saveWarpCredentials(creds: WarpCredentials) {
        context.dataStore.edit { prefs ->
            prefs[Keys.WARP_CREDENTIALS_JSON] = json.encodeToString(creds)
        }
    }

    suspend fun clearWarpCredentials() {
        context.dataStore.edit { it.remove(Keys.WARP_CREDENTIALS_JSON) }
    }

    suspend fun getStrategies(): List<DpiStrategy> {
        val bundled = loadBundledCatalog()
        val cached = context.dataStore.data.first()[Keys.CACHED_CATALOG_JSON]
        if (!cached.isNullOrBlank()) {
            val catalog = runCatching { json.decodeFromString<StrategyCatalog>(cached) }.getOrNull()
            if (catalog != null && catalog.strategies.isNotEmpty() && catalog.version >= bundled.version) {
                return catalog.strategies.sortedBy { it.priority }
            }
        }
        return bundled.strategies.sortedBy { it.priority }
    }

    suspend fun saveRemoteCatalog(rawJson: String): Boolean {
        val catalog = runCatching { json.decodeFromString<StrategyCatalog>(rawJson) }.getOrNull()
            ?: return false
        if (catalog.strategies.isEmpty()) return false
        val bundledVersion = loadBundledCatalog().version
        if (catalog.version < bundledVersion) return false
        context.dataStore.edit { it[Keys.CACHED_CATALOG_JSON] = rawJson }
        return true
    }

    private fun loadBundledCatalog(): StrategyCatalog {
        return runCatching {
            context.assets.open("strategies.json").bufferedReader().use { it.readText() }.let { raw ->
                json.decodeFromString<StrategyCatalog>(raw)
            }
        }.getOrElse {
            StrategyCatalog(
                version = 2,
                strategies = listOf(
                    DpiStrategy(
                        id = "oob_tlsrec_split",
                        name = "OOB + TLSRec + Split",
                        priority = 1,
                        dropQuic = true,
                        args = listOf("-o1", "-r1+s", "-s1+s", "-d3+s", "-a1")
                    ),
                    DpiStrategy(
                        id = "disorder_fake_ttl8",
                        name = "Disorder + TLSRec + Fake TTL 8",
                        priority = 2,
                        dropQuic = true,
                        args = listOf("-d1", "-s1+s", "-r1+s", "-f-1", "-t8", "-a1")
                    ),
                    DpiStrategy(
                        id = "disorder_multi_tlsrec",
                        name = "Multi-Disorder + TLSRec",
                        priority = 3,
                        dropQuic = true,
                        args = listOf("-d1", "-d3:5:3+s", "-r1+s", "-a1")
                    )
                )
            )
        }
    }

    companion object {
        private const val MAX_LOGS = 250
        private val _logs = MutableStateFlow<List<String>>(emptyList())
        val logs: StateFlow<List<String>> = _logs.asStateFlow()

        private val _runtime = MutableStateFlow(RuntimeSnapshot())
        val runtime: StateFlow<RuntimeSnapshot> = _runtime.asStateFlow()

        private val _availableUpdate = MutableStateFlow<UpdateInfo?>(null)
        val availableUpdate: StateFlow<UpdateInfo?> = _availableUpdate.asStateFlow()

        fun setAvailableUpdate(info: UpdateInfo?) {
            _availableUpdate.value = info
        }

        fun updateRuntime(transform: (RuntimeSnapshot) -> RuntimeSnapshot) {
            _runtime.value = transform(_runtime.value)
        }

        fun appendLog(message: String) {
            val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
            val line = "[$ts] $message"
            val updated = (_logs.value + line).takeLast(MAX_LOGS)
            _logs.value = updated
        }

        fun clearLogs() {
            _logs.value = emptyList()
        }
    }
}
