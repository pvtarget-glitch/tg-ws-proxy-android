package com.amurcanov.tgwsproxy.ui

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.ActivityNotFoundException
import android.net.Uri
import android.os.PowerManager
import android.widget.Toast
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cloud
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material.icons.filled.Public
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amurcanov.tgwsproxy.ProxyService
import com.amurcanov.tgwsproxy.SettingsStore
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private fun generateRandomSecret(): String {
    val bytes = ByteArray(16)
    java.security.SecureRandom().nextBytes(bytes)
    return bytes.joinToString("") { "%02x".format(it) }
}

fun openTelegram(context: Context, url: String) {
    try {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        context.startActivity(intent)
    } catch (_: ActivityNotFoundException) {
        Toast.makeText(
            context,
            com.amurcanov.tgwsproxy.R.string.telegram_not_found,
            Toast.LENGTH_SHORT
        ).show()
    }
}

@Composable
fun SettingsTab(settingsStore: SettingsStore) {
    val scope = rememberCoroutineScope()
    val isRunning by ProxyService.isRunning.collectAsStateWithLifecycle()
    val isReady by settingsStore.isReady.collectAsStateWithLifecycle(initialValue = false)
    val savedPort by settingsStore.port.collectAsStateWithLifecycle(initialValue = "1443")
    val savedSecret by settingsStore.secretKey.collectAsStateWithLifecycle(initialValue = "LOADING")
    val cfEnabled by settingsStore.cfproxyEnabled.collectAsStateWithLifecycle(initialValue = true)
    val mediaLimit by settingsStore.mobileMediaLimit.collectAsStateWithLifecycle(initialValue = 1)
    val directMedia by settingsStore.directMedia.collectAsStateWithLifecycle(initialValue = false)
    val cfMedia by settingsStore.cfMediaExperimental.collectAsStateWithLifecycle(initialValue = true)
    val personalWorker by settingsStore.personalCfWorker.collectAsStateWithLifecycle(initialValue = "")
    var portText by rememberSaveable(savedPort) { mutableStateOf(savedPort) }
    var showWorkerWizard by rememberSaveable { mutableStateOf(false) }

    if (!isReady || savedSecret == "LOADING") {
        Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.dp)
        }
        return
    }

    LaunchedEffect(savedSecret) {
        if (savedSecret.isEmpty()) settingsStore.saveSecretKey(generateRandomSecret())
    }
    LaunchedEffect(portText, isRunning) {
        if (!isRunning && portText != savedPort && (portText.toIntOrNull() ?: 0) in 1..65535) {
            delay(300)
            settingsStore.saveProxyPort(portText)
        }
    }
    if (showWorkerWizard) {
        CfWorkerWizardDialog(settingsStore, personalWorker) { showWorkerWizard = false }
    }

    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(stringResource(com.amurcanov.tgwsproxy.R.string.settings),
            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        AppSectionCard {
            Text("Медиа в мобильной сети", fontWeight = FontWeight.SemiBold)
            Text("Лимит соединений WebSocket с учётом подключения и передачи. Один файл может занимать несколько соединений.",
                style = MaterialTheme.typography.bodySmall)
            for ((value, label) in listOf(1 to "Авто · 3–5", 2 to "2 соединения", 4 to "4 соединения", 0 to "Без лимита сессий · Alpha 2")) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = mediaLimit == value, enabled = !isRunning,
                        onClick = { scope.launch { settingsStore.saveMobileMediaLimit(value) } })
                    Text(label)
                }
            }
            if (mediaLimit == 1) {
                Text("После 1,5 с ожидания доступно четвёртое место. Пятое помогает при паузах или запросах к другому дата-центру.",
                    style = MaterialTheme.typography.bodySmall)
            }
            Text(if (isRunning) "Для изменения останови прокси." else "Настройка применяется при запуске.",
                style = MaterialTheme.typography.bodySmall)
        }
        AppSectionCard {
            Text("Порт и секрет прокси", fontWeight = FontWeight.SemiBold)
            OutlinedTextField(
                value = portText,
                onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                label = { Text("Порт") },
                enabled = !isRunning,
                singleLine = true,
                isError = (portText.toIntOrNull() ?: 0) !in 1..65535,
                supportingText = { Text("Локальный адрес: 127.0.0.1") },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                modifier = Modifier.fillMaxWidth()
            )
            OutlinedTextField(
                value = savedSecret,
                onValueChange = {},
                label = { Text(stringResource(com.amurcanov.tgwsproxy.R.string.secret_key)) },
                readOnly = true,
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
                trailingIcon = {
                    IconButton(enabled = !isRunning, onClick = {
                        scope.launch { settingsStore.saveSecretKey(generateRandomSecret()) }
                    }) { Icon(Icons.Default.Refresh, contentDescription = "Обновить секрет") }
                }
            )
        }
        AppSectionCard {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Cloudflare CDN (пул 20 доменов)", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = cfEnabled, enabled = !isRunning,
                    onCheckedChange = { enabled -> scope.launch { settingsStore.saveCfEnabled(enabled) } })
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("CF для медиа", Modifier.weight(1f))
                Switch(checked = cfMedia, enabled = cfEnabled && !isRunning,
                    onCheckedChange = { enabled -> scope.launch { settingsStore.saveCfMediaEnabled(enabled) } })
            }
            Text("WebSocket: TLS 443 (OpenSSL), при отказе в автоматическом режиме — HTTP 80.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        AppSectionCard {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text("Медиа напрямую через Telegram", Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                Switch(checked = directMedia, enabled = !isRunning,
                    onCheckedChange = { value -> scope.launch { settingsStore.saveDirectMedia(value) } })
            }
            Text("Эксперимент для мобильной сети без регистрации. Одно соединение на дата-центр пробует Telegram по TLS 443. Остальные используют обычный маршрут. При ошибке подключения вернёмся к CF.", style = MaterialTheme.typography.bodySmall)
            Text(when {
                isRunning -> "Для изменения остановите прокси."
                !cfEnabled || (!cfMedia && personalWorker.isBlank()) -> "Для эксперимента включите Cloudflare CDN и CF для медиа как резерв."
                else -> "Личный Worker не требуется. В режиме только порта 80 эксперимент пропускается."
            }, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        CfWorkerWizardCard(personalWorker) { showWorkerWizard = true }
    }
}
