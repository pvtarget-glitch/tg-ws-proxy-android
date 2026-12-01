package com.amurcanov.tgwsproxy.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amurcanov.tgwsproxy.SettingsStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
fun UpstreamSocks5Card(settingsStore: SettingsStore, isRunning: Boolean) {
    val saved by settingsStore.upstreamConfiguration.collectAsStateWithLifecycle(initialValue = null)
    val config = saved ?: return
    var mode by remember(config.mode) { mutableIntStateOf(config.mode) }
    var endpoint by remember(config.endpoint) { mutableStateOf(config.endpoint) }
    var username by remember(config.username) { mutableStateOf(config.username) }
    var password by remember(config.password) { mutableStateOf(config.password) }
    var status by remember { mutableStateOf("") }
    var saving by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val draft = SettingsStore.UpstreamConfiguration(mode, endpoint.trim(), username, password)
    val editable = !isRunning && !saving
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Upstream SOCKS5 (ByeDPI)", style = MaterialTheme.typography.titleMedium)
            val labels = listOf("Выключено", "Только для медиа (чаты через CF)", "Весь трафик Telegram")
            labels.forEachIndexed { index, label ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = mode == index, enabled = editable, onClick = {
                        mode = index
                        status = ""
                    })
                    Text(label)
                }
            }
            if (mode != 0) {
                OutlinedTextField(
                    value = endpoint, onValueChange = { endpoint = it; status = "" },
                    label = { Text("Адрес SOCKS5 (host:port)") },
                    enabled = editable, singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                TextButton(enabled = editable, onClick = {
                    endpoint = "127.0.0.1:1080"
                    username = ""
                    password = ""
                    status = ""
                }) { Text("127.0.0.1:1080") }
                OutlinedTextField(
                    value = username, onValueChange = { username = it; status = "" },
                    label = { Text("Логин (необязательно)") },
                    enabled = editable, singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = password, onValueChange = { password = it; status = "" },
                    label = { Text("Пароль (необязательно)") },
                    visualTransformation = PasswordVisualTransformation(),
                    enabled = editable, singleLine = true, modifier = Modifier.fillMaxWidth()
                )
                Text("Используйте доверенный SOCKS5-сервер. SOCKS5 сам по себе не шифрует соединение или пароль; настройки хранятся локально. При недоступности SOCKS5 новые сессии могут перейти на Cloudflare или прямой маршрут. Не используйте этот режим, если требуется строгое проксирование.",
                    style = MaterialTheme.typography.bodySmall)
            }
            if (isRunning) Text("Остановите прокси для изменения маршрута.", style = MaterialTheme.typography.bodySmall)
            if (mode != 0 && !draft.isValid()) Text("Проверьте адрес, порт и данные авторизации.", color = MaterialTheme.colorScheme.error)
            Button(
                enabled = editable && draft.isValid(),
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    scope.launch {
                        saving = true
                        try {
                            settingsStore.saveUpstreamConfiguration(draft)
                            status = "Сохранено. Применится при следующем запуске."
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) { status = "Не удалось сохранить настройки." }
                        finally { saving = false }
                    }
                }
            ) { Text("Сохранить") }
            if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodySmall)
        }
    }
}
