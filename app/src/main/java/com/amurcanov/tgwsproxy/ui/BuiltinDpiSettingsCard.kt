package com.amurcanov.tgwsproxy.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amurcanov.tgwsproxy.SettingsStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

@Composable
fun BuiltinDpiSettingsCard(settingsStore: SettingsStore, isRunning: Boolean) {
    val saved by settingsStore.builtinDpiMode.collectAsStateWithLifecycle(initialValue = 0)
    var selected by remember(saved) { mutableIntStateOf(saved) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Встроенный обход DPI (для мобильных сетей)", style = MaterialTheme.typography.titleMedium)
            Text("Транспорт Telegram внутри локального прокси, без root и VPN. Не меняет трафик других приложений.", style = MaterialTheme.typography.bodySmall)
            listOf("Авто", "Multi-Split", "Split + OOB (экспериментально)", "Через Cloudflare").forEachIndexed { index, label ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    RadioButton(selected = selected == index, enabled = !isRunning && !busy, onClick = {
                        selected = index
                        message = ""
                    })
                    Text(label)
                }
            }
            Text("HTTP 101 подтверждает доступность маршрута, но не загрузку медиа. Раздельные записи TCP могут объединяться системой; OOB поддерживается не всеми сетями и серверами.", style = MaterialTheme.typography.bodySmall)
            if (isRunning) Text("Остановите прокси для изменения режима.", style = MaterialTheme.typography.bodySmall)
            Button(
                enabled = !isRunning && !busy,
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    scope.launch {
                        busy = true
                        try {
                            settingsStore.saveBuiltinDpiMode(selected)
                            message = "Сохранено. Применится при следующем запуске."
                        } catch (e: CancellationException) { throw e }
                        catch (_: Exception) { message = "Не удалось сохранить режим." }
                        finally { busy = false }
                    }
                }
            ) { Text("Сохранить") }
            if (message.isNotBlank()) Text(message, style = MaterialTheme.typography.bodySmall)
        }
    }
}
