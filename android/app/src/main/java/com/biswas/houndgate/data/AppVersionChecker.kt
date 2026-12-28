package com.biswas.houndgate.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class AppVersionInfo(
    val latestVersionCode: Long,
    val latestVersionName: String,
    val notes: String,
    val downloadUrl: String
)

object AppVersionChecker {
    private val client = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(5, TimeUnit.SECONDS)
        .build()

    suspend fun fetchLatest(serverUrl: String): AppVersionInfo? = withContext(Dispatchers.IO) {
        try {
            val req = Request.Builder()
                .url("${serverUrl.trimEnd('/')}/api/app-version")
                .get()
                .build()
            client.newCall(req).execute().use { resp ->
                if (!resp.isSuccessful) return@withContext null
                val json = JSONObject(resp.body?.string().orEmpty())
                if (!json.optBoolean("ok", false)) return@withContext null
                AppVersionInfo(
                    latestVersionCode = json.optLong("version_code", 0L),
                    latestVersionName = json.optString("version_name", ""),
                    notes = json.optString("notes", ""),
                    downloadUrl = json.optString("download_url", "").trim()
                )
            }
        } catch (_: Exception) {
            null
        }
    }
}
