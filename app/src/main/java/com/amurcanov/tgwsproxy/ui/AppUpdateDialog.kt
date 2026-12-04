package com.amurcanov.tgwsproxy.ui

import android.content.Intent
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.amurcanov.tgwsproxy.AppReleaseInfo
import com.amurcanov.tgwsproxy.R
import com.amurcanov.tgwsproxy.validatedReleaseUrl

@Composable
fun AppUpdateDialog(release: AppReleaseInfo, onPostpone: () -> Unit, onUpdate: () -> Unit) {
    val context = LocalContext.current
    Dialog(onDismissRequest = onPostpone,
        properties = DialogProperties(usePlatformDefaultWidth = false)) {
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
                Button(
                    modifier = Modifier.fillMaxWidth(),
                    onClick = {
                        val url = validatedReleaseUrl(release.versionTag, release.releaseUrl)
                        if (url != null) {
                            try {
                                context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                                onUpdate()
                            } catch (_: Exception) {
                                Toast.makeText(context, R.string.update_release_open_failed, Toast.LENGTH_SHORT).show()
                            }
                        }
                    }
                ) { Text(stringResource(R.string.update_release_page)) }
                TextButton(onClick = onPostpone,
                    modifier = Modifier.fillMaxWidth()) { Text(stringResource(R.string.later)) }
            }
        }
    }
}
