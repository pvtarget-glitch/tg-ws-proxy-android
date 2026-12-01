package com.amurcanov.tgwsproxy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** Single process-wide reader. Reset and capture share the same lock. */
object LogManager {
    private val lock = Any()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val journal = LogJournal()
    val logs = MutableStateFlow<List<LogEntry>>(emptyList())
    internal val journalStats = MutableStateFlow(journal.stats())
    private val recent = ArrayDeque<LogEntry>()
    private var header: LogEntry? = null
    private var job: Job? = null
    private var publisher: Job? = null
    private var process: Process? = null
    private var readerGeneration = 0L
    private var sessionGeneration = 0L
    private var cutoffMillis = Long.MIN_VALUE
    private var nextKey = 0L
    private var dirty = false
    private var lastErrorKey: String? = null

    internal fun snapshot(): LogJournalSnapshot = synchronized(lock) { journal.snapshot() }
    fun fullText(): String = snapshot().asText()
    fun uiSkippedCount(): Long = 0L

    fun startListening() {
        synchronized(lock) {
            if (job?.isActive == true) return
            val generation = ++readerGeneration
            job = scope.launch {
                // Start with a bounded backlog. A generation prevents an old
                // reader from writing after stop; session cutoff rejects stale records.
                var child: Process? = null
                try {
                    val pid = android.os.Process.myPid().toString()
                    val active = ProcessBuilder(
                        "logcat", "-v", "threadtime", "-v", "epoch", "-v", "usec", "--pid", pid
                    ).redirectErrorStream(true).start()
                    child = active
                    val accepted = synchronized(lock) {
                        if (generation != readerGeneration) false
                        else { process = active; true }
                    }
                    if (!accepted) return@launch
                    active.inputStream.bufferedReader().use { reader ->
                        while (isActive) {
                            val line = reader.readLine() ?: break
                            val parsed = parseLine(line) ?: continue
                            synchronized(lock) {
                                if (generation == readerGeneration && parsed.timestampMillis > cutoffMillis) {
                                    appendLocked(line, parsed)
                                }
                            }
                        }
                    }
                } catch (_: Exception) {
                    // A logcat failure must not stop the proxy.
                } finally {
                    child?.destroy()
                    synchronized(lock) {
                        if (process === child) process = null
                        if (generation == readerGeneration && dirty) publishLocked()
                    }
                }
            }
            publisher?.cancel()
            publisher = scope.launch {
                while (isActive) {
                    synchronized(lock) {
                        if (generation == readerGeneration && dirty) publishLocked()
                    }
                    delay(150)
                }
            }
        }
    }

    private fun appendLocked(raw: String, parsed: ParsedLine) {
        val errorKey = if (parsed.priority >= 5)
            parsed.tag + "|" + parsed.priority + "|" + parsed.rawMessage else null
        journal.append(raw, errorKey)
        val last = recent.lastOrNull()
        if (errorKey != null && errorKey == lastErrorKey && last != null) {
            recent[recent.lastIndex] = last.copy(count = (last.count + 1L).coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
        } else {
            recent.addLast(entry(parsed.message, parsed.priority, parsed.priority >= 5 || parsed.essential))
        }
        lastErrorKey = errorKey
        while (recent.size > 300 - (if (header != null) 1 else 0)) recent.removeFirst()
        dirty = true
    }

    private fun entry(message: String, priority: Int, essential: Boolean): LogEntry =
        LogEntry("log_" + nextKey++, message, 1, priority == 6, priority, essential)

    private fun publishLocked() {
        logs.value = listOfNotNull(header) + recent.toList()
        journalStats.value = journal.stats()
        dirty = false
    }

    fun stopListening() {
        synchronized(lock) {
            readerGeneration++
            job?.cancel()
            job = null
            publisher?.cancel()
            publisher = null
            process?.destroy()
            process = null
        }
    }

    /**
     * Clears both views synchronously. A header is inserted directly before
     * new records are accepted. Old logcat backlog at or before the reset
     * millisecond is discarded, including any queued UI records.
     */
    fun clearLogs(sessionHeader: String? = null): Long = synchronized(lock) {
        cutoffMillis = System.currentTimeMillis()
        sessionGeneration++
        recent.clear()
        lastErrorKey = null
        journal.clear()
        header = sessionHeader?.let {
            journal.setSessionHeader(it)
            entry(it, 4, true)
        }
        publishLocked()
        sessionGeneration
    }

    fun updateSessionHeader(generation: Long, message: String) {
        synchronized(lock) {
            val current = header ?: return
            if (generation != sessionGeneration) return
            journal.setSessionHeader(message)
            header = current.copy(message = message)
            publishLocked()
        }
    }

    private data class ParsedLine(
        val timestampMillis: Long,
        val tag: String,
        val priority: Int,
        val rawMessage: String,
        val message: String,
        val essential: Boolean
    )

    private val linePattern = Regex("""^\s*(\d{9,})(?:\.(\d+))?\s+\d+\s+\d+\s+([VDIWEFAS])\s+([^:]+):\s?(.*)$""")
    private val essentialMarkers = listOf(
        "pool", "key:", "started", "address:", "error", "failed", "blocked",
        "Пул", "Ключ:", "запущен", "Адрес:", "ошибка", "провалены", "заблокирован"
    )

    private fun parseLine(raw: String): ParsedLine? {
        val match = linePattern.matchEntire(raw) ?: return null
        val seconds = match.groupValues[1].toLongOrNull() ?: return null
        val fraction = match.groupValues[2].padEnd(3, '0').take(3).toLongOrNull() ?: 0L
        val tag = match.groupValues[4].trim()
        if (tag != "TgWsProxy" && tag != "ProxyService") return null
        val rawMessage = match.groupValues[5]
        val priority = when {
            rawMessage.startsWith("[ERROR]") -> 6
            rawMessage.startsWith("[WARN]") -> 5
            rawMessage.startsWith("[DEBUG]") -> 3
            else -> when (match.groupValues[3]) {
                "F", "A", "E" -> 6
                "W" -> 5
                "D", "V" -> 3
                else -> 4
            }
        }
        val message = rawMessage.removePrefix("[ERROR]").removePrefix("[WARN]").removePrefix("[DEBUG]").trim()
        return ParsedLine(seconds * 1000L + fraction, tag, priority, rawMessage, message,
            essentialMarkers.any { message.contains(it, ignoreCase = true) })
    }
}
