package com.dotproxy.app.updater

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import com.dotproxy.app.BuildConfig
import com.dotproxy.app.data.SettingsRepository
import com.dotproxy.app.engine.ByeDpiProcessService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.Dns
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.TimeUnit

@Serializable
private data class GitHubRelease(
    @SerialName("tag_name") val tagName: String = "",
    val assets: List<GitHubAsset> = emptyList()
)

@Serializable
private data class GitHubAsset(
    val name: String = "",
    @SerialName("browser_download_url") val downloadUrl: String = ""
)

data class UpdateInfo(
    val versionName: String,
    val apkDownloadUrl: String
)

class ApkUpdater(private val context: Context) {

    private val json = Json { ignoreUnknownKeys = true }

    private val ipv4Dns = object : Dns {
        override fun lookup(hostname: String): List<InetAddress> {
            val all = Dns.SYSTEM.lookup(hostname)
            val v4 = all.filterIsInstance<Inet4Address>()
            return v4.ifEmpty { all }
        }
    }

    private fun buildClient(useLocalSocks: Boolean, followRedirects: Boolean = true, readTimeoutSec: Long = 45): OkHttpClient {
        val builder = OkHttpClient.Builder()
            .dns(ipv4Dns)
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(readTimeoutSec, TimeUnit.SECONDS)
            .followRedirects(followRedirects)
            .followSslRedirects(followRedirects)

        if (useLocalSocks) {
            builder.proxy(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", ByeDpiProcessService.DEFAULT_PORT)))
        }
        return builder.build()
    }

    private fun isLocalSocksRunning(): Boolean {
        return runCatching {
            Socket().use { s ->
                s.connect(InetSocketAddress("127.0.0.1", ByeDpiProcessService.DEFAULT_PORT), 120)
                true
            }
        }.getOrDefault(false)
    }

    /**
     * Checks GitHub Releases for a newer version.
     * Uses HTML redirect (`github.com/<repo>/releases/latest` -> `/releases/tag/vX.Y.Z`) first
     * so mobile users behind shared CGNAT IPs never hit GitHub's 60 req/hr REST API rate limit,
     * falling back to `api.github.com` JSON API and local ByeDPI SOCKS5 if needed.
     */
    suspend fun checkForUpdate(githubRepo: String): UpdateInfo? = withContext(Dispatchers.IO) {
        val repo = githubRepo.trim().trim('/')
        if (repo.isBlank() || !repo.contains("/")) return@withContext null

        val transports = buildList {
            add(false)
            if (isLocalSocksRunning()) add(true)
        }

        for (useSocks in transports) {
            checkViaLatestRedirect(repo, useSocks)?.let { return@withContext it }
            checkViaGitHubApi(repo, useSocks)?.let { return@withContext it }
        }
        null
    }

    private fun checkViaLatestRedirect(repo: String, useSocks: Boolean): UpdateInfo? {
        return runCatching {
            val client = buildClient(useLocalSocks = useSocks, followRedirects = false, readTimeoutSec = 10)
            val req = Request.Builder()
                .url("https://github.com/$repo/releases/latest")
                .header("User-Agent", "DotProxy/${BuildConfig.VERSION_NAME}")
                .build()

            client.newCall(req).execute().use { resp ->
                val location = resp.header("Location") ?: return@use null
                if (!location.contains("/releases/tag/")) return@use null
                val rawTag = location.substringAfterLast("/releases/tag/").substringBefore("?").trim()
                val remoteVer = rawTag.trimStart('v', 'V')
                if (remoteVer.isBlank() || !isNewerVersion(remoteVer, BuildConfig.VERSION_NAME)) {
                    return@use null
                }
                val apkUrl = "https://github.com/$repo/releases/download/$rawTag/DotProxy.apk"
                UpdateInfo(versionName = remoteVer, apkDownloadUrl = apkUrl)
            }
        }.getOrNull()
    }

    private fun checkViaGitHubApi(repo: String, useSocks: Boolean): UpdateInfo? {
        return runCatching {
            val client = buildClient(useLocalSocks = useSocks, followRedirects = true, readTimeoutSec = 12)
            val req = Request.Builder()
                .url("https://api.github.com/repos/$repo/releases/latest")
                .header("Accept", "application/vnd.github+json")
                .header("User-Agent", "DotProxy/${BuildConfig.VERSION_NAME}")
                .build()

            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body?.string() ?: return@use null
                val release = json.decodeFromString<GitHubRelease>(body)
                val remoteVer = release.tagName.trimStart('v', 'V')
                if (remoteVer.isBlank() || !isNewerVersion(remoteVer, BuildConfig.VERSION_NAME)) {
                    return@use null
                }
                val apkAsset = release.assets.firstOrNull {
                    it.name.endsWith(".apk", ignoreCase = true) && !it.name.contains("debug", ignoreCase = true)
                } ?: release.assets.firstOrNull { it.name.endsWith(".apk", ignoreCase = true) }
                    ?: return@use null

                UpdateInfo(versionName = remoteVer, apkDownloadUrl = apkAsset.downloadUrl)
            }
        }.getOrNull()
    }

    /**
     * Downloads the new APK with live 0..100% progress, verifies ZIP/APK magic bytes,
     * and returns the ready local File.
     */
    suspend fun downloadApk(
        update: UpdateInfo,
        onProgress: (Int) -> Unit
    ): File? = withContext(Dispatchers.IO) {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        val targetFile = File(dir, "dotproxy-${update.versionName}.apk")

        // Reuse already downloaded valid APK if present
        if (isValidApkFile(targetFile)) {
            onProgress(100)
            return@withContext targetFile
        }

        // Clean up old cached APKs
        dir.listFiles()?.forEach { old ->
            if (old.name != targetFile.name) runCatching { old.delete() }
        }

        val transports = buildList {
            add(false)
            if (isLocalSocksRunning()) add(true)
        }

        for (useSocks in transports) {
            val downloaded = tryDownloadWithTransport(update, dir, targetFile, useSocks, onProgress)
            if (downloaded != null) return@withContext downloaded
        }

        SettingsRepository.appendLog("Обновление: не удалось скачать APK v${update.versionName}")
        null
    }

    private fun tryDownloadWithTransport(
        update: UpdateInfo,
        dir: File,
        targetFile: File,
        useSocks: Boolean,
        onProgress: (Int) -> Unit
    ): File? {
        val partFile = File(dir, "dotproxy-${update.versionName}.apk.part")
        return runCatching {
            partFile.delete()
            val client = buildClient(useLocalSocks = useSocks, followRedirects = true, readTimeoutSec = 60)
            val req = Request.Builder()
                .url(update.apkDownloadUrl)
                .header("User-Agent", "DotProxy/${BuildConfig.VERSION_NAME}")
                .build()

            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@use null
                val body = resp.body ?: return@use null
                val totalBytes = body.contentLength()
                var downloadedBytes = 0L
                var lastPercent = -1

                onProgress(0)
                body.byteStream().use { input ->
                    partFile.outputStream().use { output ->
                        val buffer = ByteArray(16 * 1024)
                        while (true) {
                            val read = input.read(buffer)
                            if (read <= 0) break
                            output.write(buffer, 0, read)
                            downloadedBytes += read
                            if (totalBytes > 0) {
                                val pct = ((downloadedBytes * 100L) / totalBytes).toInt().coerceIn(0, 100)
                                if (pct != lastPercent) {
                                    lastPercent = pct
                                    onProgress(pct)
                                }
                            }
                        }
                        output.flush()
                    }
                }

                if (totalBytes > 0 && downloadedBytes < totalBytes) {
                    partFile.delete()
                    return@use null
                }
                if (!isValidApkFile(partFile)) {
                    partFile.delete()
                    return@use null
                }

                targetFile.delete()
                if (!partFile.renameTo(targetFile)) {
                    partFile.copyTo(targetFile, overwrite = true)
                    partFile.delete()
                }
                onProgress(100)
                targetFile
            }
        }.onFailure {
            runCatching { partFile.delete() }
        }.getOrNull()
    }

    private fun isValidApkFile(file: File): Boolean {
        if (!file.exists() || file.length() < 1024 * 1024) return false
        return runCatching {
            file.inputStream().use { ins ->
                val hdr = ByteArray(4)
                val n = ins.read(hdr)
                n == 4 && hdr[0] == 0x50.toByte() && hdr[1] == 0x4B.toByte()
            }
        }.getOrDefault(false)
    }

    fun canInstallPackages(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            context.packageManager.canRequestPackageInstalls()
        } else {
            true
        }
    }

    fun buildUnknownSourcesIntent(): Intent {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            )
        } else {
            Intent(Settings.ACTION_SECURITY_SETTINGS)
        }
    }

    fun launchInstaller(apkFile: File): Boolean {
        return runCatching {
            val uri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(installIntent)
            true
        }.onFailure { err ->
            SettingsRepository.appendLog("Ошибка запуска установщика: ${err.message}")
        }.getOrDefault(false)
    }

    private fun isNewerVersion(remote: String, current: String): Boolean {
        val r = remote.substringBefore("-").split(".").mapNotNull { it.toIntOrNull() }
        val c = current.substringBefore("-").split(".").mapNotNull { it.toIntOrNull() }
        val maxLen = maxOf(r.size, c.size)
        for (i in 0 until maxLen) {
            val rv = r.getOrElse(i) { 0 }
            val cv = c.getOrElse(i) { 0 }
            if (rv != cv) return rv > cv
        }
        return false
    }
}
