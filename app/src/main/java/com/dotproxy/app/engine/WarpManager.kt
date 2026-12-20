package com.dotproxy.app.engine

import android.os.Build
import com.dotproxy.app.data.SettingsRepository
import com.dotproxy.app.data.WarpCredentials
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import mobile.EventListener
import mobile.Mobile
import mobile.Protector
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import java.net.InetSocketAddress
import java.net.Proxy
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit

/**
 * Zero-config Cloudflare WARP + AmneziaWG manager:
 * 1. Automatically registers an anonymous free Cloudflare WARP device key using Android's native
 *    Conscrypt/BoringSSL TLS 1.2 stack + DoH (with automatic local ByeDPI SOCKS5 fallback if ISP blocks SNI).
 * 2. Connects the embedded Go userspace WireGuard + AmneziaWG tunnel across clean Cloudflare endpoints.
 */
class WarpManager(
    private val repository: SettingsRepository
) {
    private val json = Json { ignoreUnknownKeys = true }

    suspend fun ensureCredentials(dns: Dns, byeDpiPort: Int?): WarpCredentials? = withContext(Dispatchers.IO) {
        repository.getWarpCredentials()?.let { existing ->
            if (existing.privateKey.isNotBlank()) return@withContext existing
        }

        val keyPairJson = runCatching { Mobile.generateWarpKeyPairJson() }.getOrNull() ?: return@withContext null
        val kpObj = runCatching { json.parseToJsonElement(keyPairJson).jsonObject }.getOrNull() ?: return@withContext null
        val privKey = kpObj["private_key"]?.jsonPrimitive?.content ?: return@withContext null
        val pubKey = kpObj["public_key"]?.jsonPrimitive?.content ?: return@withContext null

        val isoFmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val tosTimestamp = isoFmt.format(Date())
        val modelName = "${Build.MANUFACTURER} ${Build.MODEL}".trim().ifBlank { "Android Device" }

        val payload = buildJsonObject {
            put("key", pubKey)
            put("install_id", "")
            put("fcm_token", "")
            put("tos", tosTimestamp)
            put("model", modelName)
            put("serial_number", "")
            put("os_version", "16.0.0")
            put("key_type", "curve25519")
            put("tunnel_type", "wireguard")
            put("locale", "en_US")
        }.toString()

        // Try direct DoH first (genuine Android TLS 1.2 fingerprint), then through local ByeDPI if ISP blocks SNI
        val proxyCandidates = buildList<Int?> {
            add(null)
            if (byeDpiPort != null) add(byeDpiPort)
        }
        val apiPaths = listOf(
            "https://api.cloudflareclient.com/v0a5641/reg",
            "https://api.cloudflareclient.com/v0a2158/reg"
        )

        for (port in proxyCandidates) {
            val client = buildWarpApiClient(dns, port)
            for (url in apiPaths) {
                val creds = tryRegisterCall(client, url, payload, privKey)
                if (creds != null) {
                    repository.saveWarpCredentials(creds)
                    SettingsRepository.appendLog("WARP: бесплатный ключ Cloudflare получен")
                    return@withContext creds
                }
            }
        }

        SettingsRepository.appendLog("WARP: не удалось зарегистрировать ключ Cloudflare API")
        null
    }

    suspend fun connectTunnel(
        dns: Dns,
        byeDpiPort: Int?,
        protector: Protector,
        logger: EventListener?
    ): Boolean = withContext(Dispatchers.IO) {
        val creds = ensureCredentials(dns, byeDpiPort) ?: return@withContext false
        val winningEndpoint = runCatching {
            Mobile.connectWarp(
                creds.privateKey,
                creds.peerPublicKey,
                creds.clientId,
                creds.localAddressV4,
                creds.preferredEndpoint,
                protector,
                logger
            )
        }.onFailure { err ->
            SettingsRepository.appendLog("WARP: ${err.message}")
        }.getOrNull()

        if (winningEndpoint.isNullOrBlank()) {
            return@withContext false
        }

        if (winningEndpoint != creds.preferredEndpoint) {
            repository.saveWarpCredentials(creds.copy(preferredEndpoint = winningEndpoint))
        }
        true
    }

    private fun buildWarpApiClient(dns: Dns, socksPort: Int?): OkHttpClient {
        val tls12Spec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_2)
            .build()

        val builder = OkHttpClient.Builder()
            .dns(dns)
            .protocols(listOf(Protocol.HTTP_1_1))
            .connectionSpecs(listOf(tls12Spec))
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(8, TimeUnit.SECONDS)

        if (socksPort != null) {
            builder.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", socksPort)))
        }
        return builder.build()
    }

    private fun tryRegisterCall(
        client: OkHttpClient,
        url: String,
        jsonBody: String,
        privKey: String
    ): WarpCredentials? {
        return runCatching {
            val req = Request.Builder()
                .url(url)
                .post(jsonBody.toRequestBody("application/json; charset=UTF-8".toMediaType()))
                .header("User-Agent", "1.1.1.1/6.38.9-5641 (Android 16.0.0)")
                .header("CF-Client-Version", "a-6.38.9-5641")
                .header("Connection", "Keep-Alive")
                .build()

            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val raw = resp.body?.string() ?: return@use null
                parseWarpResponse(raw, privKey)
            }
        }.getOrNull()
    }

    private fun parseWarpResponse(rawJson: String, privKey: String): WarpCredentials? {
        val root = json.parseToJsonElement(rawJson).jsonObject
        val cfgObj: JsonObject = root["config"]?.jsonObject
            ?: root["result"]?.jsonObject?.get("config")?.jsonObject
            ?: return null

        val clientId = cfgObj["client_id"]?.jsonPrimitive?.content ?: ""
        val v4Addr = cfgObj["interface"]
            ?.jsonObject?.get("addresses")
            ?.jsonObject?.get("v4")
            ?.jsonPrimitive?.content
            ?.substringBefore("/")
            ?.ifBlank { "172.16.0.2" } ?: "172.16.0.2"

        val peerPub = cfgObj["peers"]
            ?.jsonArray?.firstOrNull()
            ?.jsonObject?.get("public_key")
            ?.jsonPrimitive?.content
            ?.ifBlank { DEFAULT_WARP_PEER_KEY } ?: DEFAULT_WARP_PEER_KEY

        return WarpCredentials(
            privateKey = privKey,
            peerPublicKey = peerPub,
            clientId = clientId,
            localAddressV4 = v4Addr
        )
    }

    companion object {
        private const val DEFAULT_WARP_PEER_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
    }
}
