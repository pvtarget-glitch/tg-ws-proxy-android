package com.amurcanov.tgwsproxy.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.amurcanov.tgwsproxy.NativeProxy
import com.amurcanov.tgwsproxy.ProxyService
import com.amurcanov.tgwsproxy.SettingsStore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.net.URI
import java.util.Locale

@Composable
fun CfWorkerWizardCard(domain: String, onOpen: () -> Unit) {
    OutlinedCard(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Ускорить медиа (Личный CF Worker)", fontWeight = FontWeight.SemiBold)
            Text(
                if (domain.isBlank()) "Дополнительный маршрут для медиа. Скорость зависит от сети и сервиса."
                else "Настроен: " + domain,
                style = MaterialTheme.typography.bodySmall
            )
            Button(onClick = onOpen, modifier = Modifier.fillMaxWidth()) {
                Text(if (domain.isBlank()) "Мастер настройки" else "Настроить или проверить")
            }
        }
    }
}

private fun normalizeWorkerDomain(input: String): String? {
    val raw = input.trim().lowercase(Locale.ROOT)
    val uri = runCatching { URI(if (raw.contains("://")) raw else "https://" + raw) }.getOrNull()
        ?: return null
    if (uri.scheme != "https" || uri.userInfo != null || uri.port != -1 ||
        uri.query != null || uri.fragment != null || !uri.path.isNullOrEmpty() && uri.path != "/") return null
    val host = uri.host ?: return null
    val labels = host.split('.')
    return host.takeIf {
        it.length <= 253 && labels.size >= 4 && it.endsWith(".workers.dev") &&
            labels.all { label ->
                label.length in 1..63 && !label.startsWith("-") && !label.endsWith("-") &&
                    label.all { ch -> ch in 'a'..'z' || ch in '0'..'9' || ch == '-' }
            }
    }
}

@Composable
fun CfWorkerWizardDialog(settingsStore: SettingsStore, savedDomain: String, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var input by rememberSaveable { mutableStateOf(savedDomain) }
    var step by rememberSaveable { mutableIntStateOf(1) }
    var adminConfirmed by rememberSaveable { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var status by rememberSaveable { mutableStateOf("") }
    val domain = normalizeWorkerDomain(input)

    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Личный Cloudflare Worker") },
        text = {
            Column(
                Modifier.fillMaxWidth().heightIn(max = 440.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                LinearProgressIndicator(progress = { step / 3f }, modifier = Modifier.fillMaxWidth())
                Text("Шаг $step из 3", style = MaterialTheme.typography.labelLarge)
                when (step) {
                    1 -> {
                        Text("1. Создание Worker", fontWeight = FontWeight.Bold)
                        Text("Настройку выполняет совершеннолетний владелец аккаунта Cloudflare. Если вам нет 18 лет, этот этап должен выполнить родитель или опекун.")
                        Text("В панели Workers & Pages: Create → Workers → Hello World → Deploy → Edit Code.")
                        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
                            Checkbox(checked = adminConfirmed, onCheckedChange = { adminConfirmed = it })
                            Text("Я — совершеннолетний администратор аккаунта и принимаю условия сервиса.")
                        }
                        Button(
                            enabled = adminConfirmed,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                try {
                                    context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://dash.cloudflare.com/")))
                                } catch (_: Exception) {
                                    status = "Не удалось открыть браузер."
                                }
                            }
                        ) { Text("Открыть Cloudflare Workers") }
                    }
                    2 -> {
                        Text("2. Код Worker", fontWeight = FontWeight.Bold)
                        Text("Администратор заменяет код Hello World и нажимает Deploy. Шаблон 1.2.6.8 сохраняет WebSocket чатов. Экспериментальный HTTP-маршрут медиа проверяет реальный HEAD Telegram через TLS 443; совместимость POST не подтверждена. Предыдущий шаблон необходимо заменить.")
                        Text("Если Worker уже создан в предыдущей версии приложения, совершеннолетнему администратору необходимо заменить его код новым шаблоном и повторно выполнить Deploy. Обновление APK само по себе не обновляет удалённый Worker.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text("Worker доступен по публичному адресу; возможны лимиты и расходы по тарифу аккаунта. Не публикуйте его адрес без необходимости.", style = MaterialTheme.typography.bodySmall)
                        Button(modifier = Modifier.fillMaxWidth(), enabled = adminConfirmed, onClick = {
                            try {
                                val code = context.assets.open("telegram-worker.js").bufferedReader().use { it.readText() }
                                val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                clipboard.setPrimaryClip(ClipData.newPlainText("Telegram Worker", code))
                                status = "Код скопирован."
                            } catch (_: Exception) {
                                status = "Не удалось скопировать код."
                            }
                        }) { Text("Скопировать код воркера") }
                    }
                    3 -> {
                        Text("3. Домен и проверка", fontWeight = FontWeight.Bold)
                        OutlinedTextField(
                            value = input,
                            onValueChange = { input = it; status = "" },
                            enabled = !busy,
                            singleLine = true,
                            isError = input.isNotBlank() && domain == null,
                            label = { Text("Домен Worker") },
                            placeholder = { Text("name.account.workers.dev") },
                            supportingText = { Text("HTTPS, без пути и параметров.") },
                            modifier = Modifier.fillMaxWidth()
                        )
                        Text("Сохранение включит личный Worker для медиа. Чаты проверяются через HTTP 101; медиа — по реальному ответу HEAD upstream. Успешный HEAD не гарантирует работу POST или передачу файлов.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Button(
                            enabled = !busy && domain != null,
                            modifier = Modifier.fillMaxWidth(),
                            onClick = {
                                val selected = domain ?: return@Button
                                scope.launch {
                                    busy = true
                                    status = "Сохраняем и проверяем…"
                                    try {
                                        settingsStore.savePersonalCfWorker(selected)
                                        val active = ProxyService.isRunning.value
                                        val applied = if (active) withTimeoutOrNull(4000L) {
                                            ProxyService.appliedPersonalWorker.first { it == selected }
                                        } != null else false
                                        val raw = withContext(Dispatchers.IO) { NativeProxy.probeCfWorkerJson(selected) }
                                        val report = JSONObject(raw ?: "{}")
                                        fun describeRoute(name: String, key: String): String {
                                            val route = report.optJSONObject(key)
                                                ?: return name + ": " + report.optString("detail", "нет ответа")
                                            return name + ": " + if (route.optBoolean("ok"))
                                                (if (key == "media") "HEAD upstream принят (" else "HTTP 101 (") + route.optLong("elapsed_ms") + " мс)"
                                            else route.optString("detail", "нет ответа")
                                        }
                                        val result = describeRoute("Чаты", "chat") + "\n" +
                                            describeRoute("Медиа", "media") + "\n" +
                                            "Полная загрузка файлов не проверена."
                                        val saved = if (applied) "Сохранён и применён."
                                            else if (!active) "Сохранён. Будет применён при запуске прокси."
                                            else "Сохранён. Применение в активном прокси не подтверждено; перезапустите его."
                                        status = saved + "\n" + result
                                    } catch (e: CancellationException) {
                                        throw e
                                    } catch (_: Exception) {
                                        status = "Не удалось завершить настройку. Проверьте сохранённый домен."
                                    } finally { busy = false }
                                }
                            }
                        ) { Text(if (busy) "Проверка…" else "Сохранить и проверить") }
                        if (savedDomain.isNotBlank()) {
                            TextButton(enabled = !busy, onClick = {
                                scope.launch {
                                    try {
                                        settingsStore.removePersonalCfWorker()
                                        input = ""
                                        status = "Личный Worker удалён из настроек."
                                    } catch (e: CancellationException) { throw e }
                                    catch (_: Exception) { status = "Не удалось удалить настройку." }
                                }
                            }) { Text("Удалить личный Worker") }
                        }
                    }
                }
                if (busy) LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                if (status.isNotBlank()) Text(status, style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = { if (step < 3) { step++; status = "" } else onDismiss() }
            ) { Text(if (step < 3) "Далее" else "Закрыть") }
        },
        dismissButton = {
            TextButton(enabled = !busy, onClick = {
                if (step > 1) { step--; status = "" } else onDismiss()
            }) { Text(if (step > 1) "Назад" else "Отмена") }
        }
    )
}
