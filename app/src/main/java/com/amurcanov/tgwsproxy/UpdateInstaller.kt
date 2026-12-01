package com.amurcanov.tgwsproxy

import android.app.DownloadManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.os.ParcelFileDescriptor
import android.provider.Settings
import androidx.core.content.FileProvider
import androidx.core.content.pm.PackageInfoCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.util.Locale

/** Downloads start only on a user action; the Android installer retains consent. */
object UpdateInstaller {
    private val downloadLock = Mutex()
    private const val MIME_APK = "application/vnd.android.package-archive"

    suspend fun download(context: Context, release: AppReleaseInfo, progress: (Int) -> Unit): File =
        withContext(Dispatchers.IO) {
            downloadLock.withLock {
                val app = context.applicationContext
                val asset = release.asset ?: throw IOException("No compatible APK")
                require(isStableTag(release.versionTag) &&
                    isNewerVersion(BuildConfig.VERSION_NAME, release.versionTag) &&
                    asset.name in assetNames(release.versionTag, Build.SUPPORTED_ABIS.toList(), Build.VERSION.SDK_INT) &&
                    asset.url == "$UPDATE_REPO_URL/releases/download/${release.versionTag}/${asset.name}" &&
                    asset.size in 1L..MAX_UPDATE_BYTES)

                val manager = app.getSystemService(Context.DOWNLOAD_SERVICE) as DownloadManager
                val privateDir = File(app.filesDir, "updates")
                if (!privateDir.isDirectory && !privateDir.mkdirs()) throw IOException("Update directory")
                val staged = File.createTempFile("update-", ".apk", privateDir)
                var downloadId: Long? = null
                var complete = false
                try {
                    // DM stores the transfer in app-specific external storage;
                    // verification and installation use a private internal copy.
                    val request = DownloadManager.Request(Uri.parse(asset.url))
                        .setTitle(asset.name)
                        .setDescription(app.getString(R.string.update_downloading))
                        .setMimeType(MIME_APK)
                        .setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE)
                        .setAllowedOverMetered(true)
                        .setAllowedOverRoaming(false)
                        .setDestinationInExternalFilesDir(app, Environment.DIRECTORY_DOWNLOADS, staged.name)
                    val id = manager.enqueue(request)
                    downloadId = id
                    withTimeout(15L * 60L * 1000L) {
                        var done = false
                        while (!done) {
                            manager.query(DownloadManager.Query().setFilterById(id)).use { cursor ->
                                if (cursor == null || !cursor.moveToFirst()) throw IOException("Download missing")
                                val status = cursor.getInt(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS))
                                val bytes = cursor.getLong(cursor.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR))
                                if (bytes > asset.size) throw IOException("Unexpected APK length")
                                progress((bytes.coerceAtLeast(0L) * 100L / asset.size).coerceIn(0L, 100L).toInt())
                                when (status) {
                                    DownloadManager.STATUS_SUCCESSFUL -> done = true
                                    DownloadManager.STATUS_FAILED -> throw IOException("Download failed")
                                }
                            }
                            if (!done) delay(500L)
                        }
                    }
                    val sha = MessageDigest.getInstance("SHA-256")
                    var total = 0L
                    ParcelFileDescriptor.AutoCloseInputStream(manager.openDownloadedFile(id)).use { input ->
                        staged.outputStream().use { output ->
                            val buffer = ByteArray(64 * 1024)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                total += n
                                if (total > asset.size) throw IOException("Unexpected APK length")
                                sha.update(buffer, 0, n)
                                output.write(buffer, 0, n)
                            }
                        }
                    }
                    val digest = sha.digest().joinToString("") { "%02x".format(Locale.ROOT, it.toInt() and 0xff) }
                    if (total != asset.size || (asset.sha256 != null && digest != asset.sha256))
                        throw IOException("APK integrity check failed")
                    verifyPackage(app, staged, release.versionTag)
                    // Only delete older private APKs after successful verification.
                    privateDir.listFiles()?.filter { it != staged && it.extension == "apk" }?.forEach { it.delete() }
                    progress(100)
                    complete = true
                    staged
                } finally {
                    downloadId?.let { runCatching { manager.remove(it) } }
                    if (!complete) staged.delete()
                }
            }
        }

    @Suppress("DEPRECATION")
    private fun verifyPackage(context: Context, file: File, versionTag: String) {
        val pm = context.packageManager
        val installed = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
        val archive = pm.getPackageArchiveInfo(file.absolutePath, PackageManager.GET_SIGNATURES)
            ?: throw IOException("Invalid APK")
        val expected = installed.signatures?.toSet().orEmpty()
        val actual = archive.signatures?.toSet().orEmpty()
        if (archive.packageName != context.packageName ||
            archive.versionName != versionTag.removePrefix("v") ||
            PackageInfoCompat.getLongVersionCode(archive) <= PackageInfoCompat.getLongVersionCode(installed) ||
            expected.isEmpty() || actual != expected) throw IOException("APK package, version or signer mismatch")
    }

    fun canInstall(context: Context): Boolean =
        Build.VERSION.SDK_INT < 26 || context.packageManager.canRequestPackageInstalls()

    /** Open the system's permission UI only when explicitly requested. */
    fun openInstallPermission(context: Context) {
        if (Build.VERSION.SDK_INT >= 26) {
            context.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:" + context.packageName)))
        }
    }

    /** Standard package installer; does not grant itself permissions or install silently. */
    fun install(context: Context, file: File) {
        check(canInstall(context)) { "Android installation permission is not available" }
        val dir = File(context.filesDir, "updates").canonicalFile
        check(file.isFile && file.canonicalFile.parentFile == dir)
        val uri = FileProvider.getUriForFile(context, context.packageName + ".updates", file)
        context.startActivity(Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, MIME_APK)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        })
    }
}
