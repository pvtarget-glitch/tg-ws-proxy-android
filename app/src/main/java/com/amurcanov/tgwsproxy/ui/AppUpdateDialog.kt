package com.amurcanov.tgwsproxy.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.amurcanov.tgwsproxy.AppReleaseInfo
import com.amurcanov.tgwsproxy.R
import com.amurcanov.tgwsproxy.UpdateInstaller
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.launch
import java.io.File

@Composable
fun AppUpdateDialog(release: AppReleaseInfo, onPostpone: () -> Unit, onUpdate: () -> Unit) {
    val context = LocalContext.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val scope = rememberCoroutineScope()
    var busy by remember(release.versionTag) { mutableStateOf(false) }
    var progress by remember(release.versionTag) { mutableIntStateOf(0) }
    var ready by remember(release.versionTag) { mutableStateOf<File?>(null) }
    var status by remember(release.versionTag) { mutableStateOf("") }

    fun installReady(file: File) {
        if (!UpdateInstaller.canInstall(context)) {
            status = context.getString(R.string.update_install_permission)
            return
        }
        if (!lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) {
            status = context.getString(R.string.update_ready)
            return
        }
        try {
            UpdateInstaller.install(context, file)
            onUpdate()
        } catch (_: Exception) {
            status = context.getString(R.string.update_install_failed)
        }
    }

    Dialog(
        onDismissRequest = { if (!busy) onPostpone() },
        properties = DialogProperties(usePlatformDefaultWidth = false, dismissOnBackPress = !busy,
            dismissOnClickOutside = !busy)
    ) {
        Surface(
            shape = RoundedCornerShape(28.dp),
            color = MaterialTheme.colorScheme.surface,
            tonalElevation = 8.dp,
            modifier = Modifier.fillMaxWidth(0.92f)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(22.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Text(stringResource(R.string.update_available_title),
                    style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onSurface)
                Text(stringResource(R.string.update_available_description, release.versionTag),
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                release.asset?.let { Text(it.name, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant) }
                if (busy) {
                    LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth())
                    Text(stringResource(R.string.update_download_progress, progress))
                }
                if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)

                if (release.asset != null) {
                    Button(
                        enabled = !busy,
                        modifier = Modifier.fillMaxWidth(),
                        onClick = {
                            val file = ready
                            if (file != null) {
                                if (UpdateInstaller.canInstall(context)) installReady(file)
                                else try { UpdateInstaller.openInstallPermission(context) }
                                catch (_: Exception) { status = context.getString(R.string.update_install_failed) }
                            } else {
                                busy = true
                                status = ""
                                progress = 0
                                scope.launch {
                                    try {
                                        val downloaded = UpdateInstaller.download(context, release) { progress = it }
                                        ready = downloaded
                                        installReady(downloaded)
                                    } catch (_: TimeoutCancellationException) {
                                        status = context.getString(R.string.update_download_failed)
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (_: Exception) {
                                        status = context.getString(R.string.update_download_failed)
                                    } finally { busy = false }
                                }
                            }
                        }
                    ) {
                        Text(if (ready == null) stringResource(R.string.update_download_install)
                            else if (!UpdateInstaller.canInstall(context))
                                stringResource(R.string.update_open_permission)
                            else stringResource(R.string.update_install_now))
                    }
                } else {
                    Text(stringResource(R.string.update_no_compatible_apk), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }

                OutlinedButton(enabled = !busy, onClick = { openUrlInBrowser(context, release.releaseUrl) },
                    modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.update_release_page)) }
                TextButton(enabled = !busy, onClick = onPostpone,
                    modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.later)) }
            }
        }
    }
}
