package com.amurcanov.tgwsproxy.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.amurcanov.tgwsproxy.ProxyService
import org.json.JSONArray
import org.json.JSONObject

private fun speed(bytes: Long) = "%.1f КиБ/с".format(bytes / 1024.0)
private fun mbps(bytes: Long) = "%.3f Мбит/с".format(bytes / 125000.0)
private fun band(i: Int) = listOf("1–2", "3–5", "6–8", "9+")[i]

@Composable
private fun Metric(label: String, value: String) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(label, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
        Text(value, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
    }
}

@Composable
private fun Heading(label: String) {
    HorizontalDivider(Modifier.padding(vertical = 4.dp))
    Text(label, style = MaterialTheme.typography.titleSmall)
}

@Composable
private fun Chart(samples: JSONArray) {
    val values = List(samples.length()) { samples.optLong(it) }
    val peak = values.maxOrNull() ?: 0L
    val bars = MaterialTheme.colorScheme.primary
    val grid = MaterialTheme.colorScheme.outlineVariant
    val description = "За ${values.size} с, пик ${speed(peak)}, без передачи ${values.count { it == 0L }} с"
    Metric("Пик за секунду", speed(peak))
    Canvas(Modifier.fillMaxWidth().height(96.dp).semantics { contentDescription = description }) {
        for (i in 0..4) {
            val y = size.height * i / 4
            drawLine(grid, Offset(0f, y), Offset(size.width, y), 1.dp.toPx())
        }
        val step = size.width / 60f
        values.forEachIndexed { index, value ->
            val h = size.height * value.toFloat() / peak.coerceAtLeast(1)
            drawRect(bars, Offset((60 - values.size + index) * step, size.height - h), Size(step * .78f, h))
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        listOf("−60 с", "−30 с", "сейчас").forEach { Text(it, style = MaterialTheme.typography.labelSmall) }
    }
    Metric("Секунд без данных", "${values.count { it == 0L }} из ${values.size}")
}

@Composable
private fun Details(data: JSONObject) {
    val seconds = data.getLong("seconds")
    val rates = data.getJSONArray("rates")
    val live = data.getJSONArray("live")
    val dc = data.getJSONArray("dc")
    val bands = data.getJSONArray("bands")
    val gaps = data.getJSONArray("gaps")
    data.optJSONArray("sessions")?.let { sessions ->
        val mode = when (sessions.optInt(0)) {
            0 -> "без лимита"
            1 -> "авто 3–5"
            else -> sessions.optInt(0).toString()
        }
        Metric("Лимит на мобильной сети", mode)
        Metric("Занято мест / ждут места", "${sessions.optInt(1)} / ${sessions.optInt(2)}")
        if (sessions.optInt(2) > 0) {
            Metric("Самое долгое ожидание", "%.1f с".format(data.optLong("oldest_ms") / 1000.0))
        }
        Metric("Получали данные за 3 с", data.optInt("flowing").toString())
    }
    Metric("В очереди на подключение", data.optInt("waiting").toString())
    Metric("Подключаются", data.optInt("connecting").toString())
    Metric("Из них ждут сетевой попытки", data.optInt("dial_queue").toString())
    Metric("Ждут ответа после отправки", data.optInt("pending").toString())
    if (seconds == 0L) {
        Text("Ожидаем передачу медиа. Запусти загрузку большого файла в Telegram.")
        return
    }
    Metric("Передавали за последнюю секунду", data.optInt("sending").toString())
    Metric("Максимум за минуту", data.optInt("peak_sending").toString())
    Chart(data.getJSONArray("graph"))
    Heading("Сообщения WebSocket")
    Metric("Завершено от 32 КиБ", data.optLong("large_messages").toString())
    Metric("Их объём", "%.2f МиБ".format(data.optLong("large_bytes") / 1048576.0))
    Metric("Прервано до остановки", data.optLong("interrupted").toString())
    Metric("В прерванных сообщениях", "%.2f МиБ".format(data.optLong("interrupted_bytes") / 1048576.0))
    Text("Одному файлу могут соответствовать несколько сообщений. Счётчики не подтверждают сохранение файла.", style = MaterialTheme.typography.bodySmall)
    Heading("С первого байта медиа")
    Metric("Первые 5 с", if (rates.isNull(0)) "…" else mbps(rates.getLong(0)))
    Metric("Следующие 60 с", if (rates.isNull(1)) "ещё ${65 - seconds} с" else mbps(rates.getLong(1)))
    if (!rates.isNull(1) && rates.getLong(0) > 0) {
        Metric("Изменение", "%+.1f %%".format(100.0 * (rates.getLong(1).toDouble() / rates.getLong(0) - 1)))
    }
    Text("Учитываются и паузы. Скорость зависит от спроса на данные. Измерение не определяет причину ограничения.", style = MaterialTheme.typography.bodySmall)
    Heading("Суммарная скорость за минуту")
    Text("По числу соединений, передававших данные в одну секунду", style = MaterialTheme.typography.bodySmall)
    for (i in 0 until bands.length()) {
        val row = bands.getJSONArray(i)
        val count = row.getLong(0)
        if (count > 0) Metric("${band(i)} · $count с", speed(row.getLong(1) / count))
    }
    Heading("Ожидание данных")
    Text("По числу открытых соединений при ответе. Среднее и максимум от отправки до следующих данных, в мс.", style = MaterialTheme.typography.bodySmall)
    if ((0 until gaps.length()).all { gaps.getJSONArray(it).getLong(0) == 0L }) Text("Нет замеров")
    for (i in 0 until gaps.length()) {
        val row = gaps.getJSONArray(i)
        val n = row.getLong(0)
        if (n > 0) Metric("${band(i)} · $n зам.", "${row.getLong(1) / n} / ${row.getLong(2)}")
    }
    Heading("Скорость соединений за 5 с")
    Text("Прогресс относится к сообщению WebSocket. Размер файла Telegram неизвестен.", style = MaterialTheme.typography.bodySmall)
    if (live.length() == 0) Text("Нет активных соединений")
    for (i in 0 until live.length()) {
        val row = live.getJSONArray(i)
        Metric("DC${row.getInt(1)} · #${row.getLong(0)}", speed(row.getLong(2)))
        val partial = row.optLong(4)
        val expected = row.optLong(5)
        val idle = if (row.isNull(6)) "нет данных" else "%.1f с назад".format(row.optLong(6) / 1000.0)
        Text("Последние данные · $idle   Завершено · ${row.optLong(7)}", style = MaterialTheme.typography.bodySmall)
        if (partial > 0) {
            val size = if (expected > 0) "$partial из $expected Б · ${partial * 100 / expected}%" else "$partial Б · размер пока неизвестен"
            Text(size, style = MaterialTheme.typography.bodySmall)
        }
    }
    Heading("Дата-центры")
    for (i in 0 until dc.length()) {
        val row = dc.getJSONArray(i)
        Metric("DC${row.getInt(0)} · сессий ${row.getLong(1)} · обрывов ${row.getLong(3)}",
            "%.2f МиБ".format(row.getLong(2) / 1048576.0))
    }
}

@Composable
internal fun TransferReportButton() {
    var show by remember { mutableStateOf(false) }
    TextButton(onClick = { show = true }, contentPadding = PaddingValues(horizontal = 4.dp)) {
        Text("График и отчёт по медиа")
    }
    if (!show) return
    val raw by ProxyService.transferReport.collectAsStateWithLifecycle()
    val running by ProxyService.isRunning.collectAsStateWithLifecycle()
    val data = remember(raw) { runCatching { JSONObject(raw) }.getOrNull() }
    AlertDialog(
        onDismissRequest = { show = false },
        title = { Text(if (running) "Медиа WebSocket" else "Последний замер") },
        text = {
            Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(7.dp)) {
                if (data == null) Text("Запусти прокси и начни загрузку медиа в Telegram.")
                else Details(data)
            }
        },
        confirmButton = { TextButton(onClick = { show = false }) { Text("Закрыть") } }
    )
}
