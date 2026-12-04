package com.amurcanov.tgwsproxy

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

const val UPDATE_CHECK_NEVER = -1
const val DEFAULT_UPDATE_CHECK_INTERVAL_HOURS = 12
internal const val UPDATE_REPO_URL = "https://github.com/pvtarget-glitch/tg-ws-proxy-android"
private const val GITHUB_LATEST_RELEASE_URL = "https://api.github.com/repos/pvtarget-glitch/tg-ws-proxy-android/releases/latest"
private const val UPDATE_LOG_TAG = "TgWsProxy"
private val STABLE_TAG = Regex("^v?\\d+(?:\\.\\d+){2,3}$")
private val VERSION_NUMBER_REGEX = Regex("\\d+(?:\\.\\d+)*")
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

data class AppReleaseInfo(
    val versionTag: String,
    val releaseUrl: String
)

const val UPDATE_DIALOG_ACTION_POSTPONED = "postponed"
const val UPDATE_DIALOG_ACTION_UPDATE = "update"

/** Only published stable releases from this fork can offer a release page. */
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
        parseRelease(release)
    } catch (e: Exception) {
        Log.w(UPDATE_LOG_TAG, "Update check failed: " + e.javaClass.simpleName)
        null
    } finally { conn?.disconnect() }
}

internal fun isStableTag(tag: String): Boolean = STABLE_TAG.matches(tag)

internal fun validatedReleaseUrl(tag: String, htmlUrl: String): String? {
    if (!isStableTag(tag) || !tag.startsWith("v")) return null
    return htmlUrl.takeIf { it == "$UPDATE_REPO_URL/releases/tag/$tag" }
}

private fun parseRelease(json: JSONObject): AppReleaseInfo? {
    if (json.optBoolean("draft") || json.optBoolean("prerelease")) return null
    val tag = json.optString("tag_name")
    val releaseUrl = validatedReleaseUrl(tag, json.optString("html_url")) ?: return null
    return AppReleaseInfo(tag, releaseUrl)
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
