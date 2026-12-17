package com.dotproxy.app.updater

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import com.dotproxy.app.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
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
    private val client = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    suspend fun checkForUpdate(githubRepo: String): UpdateInfo? = withContext(Dispatchers.IO) {
        if (githubRepo.isBlank() || !githubRepo.contains("/")) return@withContext null
        runCatching {
            val req = Request.Builder()
                .url("https://api.github.com/repos/$githubRepo/releases/latest")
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

    suspend fun downloadAndInstall(update: UpdateInfo): Boolean = withContext(Dispatchers.IO) {
        runCatching {
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val apkFile = File(dir, "dotproxy-${update.versionName}.apk")

            val req = Request.Builder()
                .url(update.apkDownloadUrl)
                .header("User-Agent", "DotProxy/${BuildConfig.VERSION_NAME}")
                .build()

            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext false
                resp.body?.byteStream()?.use { input ->
                    apkFile.outputStream().use { output -> input.copyTo(output) }
                } ?: return@withContext false
            }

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
