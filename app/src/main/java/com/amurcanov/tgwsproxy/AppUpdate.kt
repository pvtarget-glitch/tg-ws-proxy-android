package com.amurcanov.tgwsproxy

import android.content.Context
import android.os.Build
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.Locale

const val UPDATE_CHECK_NEVER = -1
const val DEFAULT_UPDATE_CHECK_INTERVAL_HOURS = 12
internal const val UPDATE_REPO_URL = "https://github.com/pvtarget-glitch/tg-ws-proxy-android"
private const val GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/pvtarget-glitch/tg-ws-proxy-android/releases/latest"
private const val UPDATE_LOG_TAG = "TgWsProxy"
internal const val MAX_UPDATE_BYTES = 100L * 1024 * 1024
private val STABLE_TAG = Regex("^v?\\d+(?:\\.\\d+){2,3}$")
private val VERSION_NUMBER_REGEX = Regex("\\d+(?:\\.\\d+)*")
private val SHA256 = Regex("^[a-f0-9]{64}$")
@Volatile private var githubApiCooldownUntilMs = 0L

fun updateIntervalHoursToMillis(hours: Int): Long? =
    if (hours <= 0) null else hours * 60L * 60L * 1000L

fun updateIntervalLabel(context: Context, hours: Int): String = when (hours) {
    7 -> context.getString(R.string.interval_7h)
    24 -> context.getString(R.string.interval_24h)
    48 -> context.getString(R.string.interval_48h)
    UPDATE_CHECK_NEVER -> context.getString(R.string.interval_never)
    else -> context.getString(R.string.interval_hours, hours)
}

fun updateIntervalLabel(hours: Int): String = when (hours) {
    7 -> "7 h"
    24 -> "24 h"
    48 -> "48 h"
    UPDATE_CHECK_NEVER -> "Never"
    else -> "$hours h"
}

data class UpdateAsset(
    val name: String,
    val url: String,
    val size: Long,
    val sha256: String?
)

data class AppReleaseInfo(
    val versionTag: String,
    val releaseUrl: String,
    val source: RemoteVersionSource = RemoteVersionSource.Release,
    val asset: UpdateAsset? = null
)

enum class RemoteVersionSource { Release, Tag }
const val UPDATE_DIALOG_ACTION_POSTPONED = "postponed"
const val UPDATE_DIALOG_ACTION_UPDATE = "update"

/** Only published stable releases from this fork can offer an APK. */
@Suppress("UNUSED_PARAMETER")
suspend fun fetchLatestReleaseInfo(localVersion: String? = null): AppReleaseInfo? = withContext(Dispatchers.IO) {
    if (System.currentTimeMillis() < githubApiCooldownUntilMs) return@withContext null
    var conn: HttpURLConnection? = null
    try {
        conn = URL(GITHUB_LATEST_RELEASE_URL).openConnection() as HttpURLConnection
        conn.instanceFollowRedirects = false
        conn.useCaches = false
        conn.requestMethod = "GET"
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        conn.setRequestProperty("X-GitHub-Api-Version", "2022-11-28")
        conn.setRequestProperty("User-Agent", "TGWSProxyAndroid/" + BuildConfig.VERSION_NAME)
        conn.connectTimeout = 8_000
        conn.readTimeout = 8_000
        val status = conn.responseCode
        if (status != 200) {
            if (status == 403 || status == 429) {
                val now = System.currentTimeMillis()
                val retry = conn.getHeaderField("Retry-After")?.toLongOrNull()
                    ?.coerceIn(1L, 86_400L)?.let { now + it * 1000L }
                val reset = conn.getHeaderField("X-RateLimit-Reset")?.toLongOrNull()
                    ?.let { it * 1000L }?.takeIf { it > now }
                githubApiCooldownUntilMs = maxOf(now + 60_000L, retry ?: 0L, reset ?: 0L,
                    if (retry == null && reset == null) now + 30L * 60L * 1000L else 0L)
            }
            Log.w(UPDATE_LOG_TAG, "Update check: HTTP $status")
            return@withContext null
        }
        val release = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        parseRelease(release, Build.SUPPORTED_ABIS.toList(), Build.VERSION.SDK_INT)
    } catch (e: Exception) {
        Log.w(UPDATE_LOG_TAG, "Update check failed: " + e.javaClass.simpleName)
        null
    } finally { conn?.disconnect() }
}

internal fun isStableTag(tag: String): Boolean = STABLE_TAG.matches(tag)

internal fun assetNames(versionTag: String, abis: List<String>, sdk: Int): List<String> {
    if (!isStableTag(versionTag) || sdk < 21) return emptyList()
    val prefix = "tg-ws-proxy-android-" + versionTag.removePrefix("v") + "-"
    val result = mutableListOf<String>()
    for (abi in abis) {
        when (abi) {
            "arm64-v8a" -> if (sdk >= 24) result.add(prefix + "v8a-minsdk24.apk")
            "armeabi-v7a" -> result.add(prefix + "v7a-minsdk21.apk")
        }
    }
    if (abis.any { it == "arm64-v8a" || it == "armeabi-v7a" })
        result.add(prefix + "universal.apk")
    return result.distinct()
}

private fun parseRelease(json: JSONObject, abis: List<String>, sdk: Int): AppReleaseInfo? {
    if (json.optBoolean("draft") || json.optBoolean("prerelease")) return null
    val tag = json.optString("tag_name")
    if (!isStableTag(tag) || !tag.startsWith("v")) return null
    val releaseUrl = "$UPDATE_REPO_URL/releases/tag/$tag"
    if (json.optString("html_url") != releaseUrl) return null
    val assets = json.optJSONArray("assets")
    val available = mutableMapOf<String, UpdateAsset>()
    if (assets != null) {
        for (i in 0 until assets.length()) {
            val item = assets.optJSONObject(i) ?: continue
            val name = item.optString("name")
            val url = item.optString("browser_download_url")
            val size = item.optLong("size")
            if (item.optString("state") != "uploaded" ||
                url != "$UPDATE_REPO_URL/releases/download/$tag/$name" ||
                size !in 1L..MAX_UPDATE_BYTES) continue
            val digest = item.optString("digest", "").lowercase(Locale.ROOT)
            val sha = digest.removePrefix("sha256:").takeIf { digest.startsWith("sha256:") && SHA256.matches(it) }
            if (digest.isNotEmpty() && digest != "null" && sha == null) continue
            available[name] = UpdateAsset(name, url, size, sha)
        }
    }
    val chosen = assetNames(tag, abis, sdk).firstNotNullOfOrNull { available[it] }
    return AppReleaseInfo(tag, releaseUrl, asset = chosen)
}

fun isNewerVersion(local: String, remote: String): Boolean {
    val l = versionParts(local)
    val r = versionParts(remote)
    if (r.isEmpty()) return false
    for (i in 0 until maxOf(l.size, r.size)) {
        val cmp = r.getOrElse(i) { 0 }.compareTo(l.getOrElse(i) { 0 })
        if (cmp != 0) return cmp > 0
    }
    // A published stable release supersedes its same-number RC.
    return isStableTag(remote) && !isStableTag(local)
}

private fun versionParts(version: String): List<Int> =
    VERSION_NUMBER_REGEX.find(version.trim())?.value?.split(".")?.mapNotNull { it.toIntOrNull() }
        ?: emptyList()
