package com.amurcanov.tgwsproxy

/**
 * Bounded journal, independent of UI filtering. Consecutive identical
 * warnings/errors are represented by their first raw record and xN.
 * All other records are retained verbatim; loss from caps is reported.
 */
internal class LogJournal(
    private val maxEntries: Int = 30_000,
    private val maxBytes: Int = 12 * 1024 * 1024
) {
    init { require(maxEntries > 0 && maxBytes > 0) }

    private data class Record(val line: String, val errorKey: String?, val count: Long = 1L) {
        fun rendered(): String = if (count > 1) "$line x$count" else line
        fun bytes(): Long = rendered().toByteArray(Charsets.UTF_8).size.toLong() + 1L
    }

    private val lines = ArrayDeque<Record>()
    private var header: Record? = null
    private var retainedBytes = 0L
    private var evictedCount = 0L
    private var capturedCount = 0L
    private var consecutive = false

    @Synchronized
    fun setSessionHeader(line: String) {
        val next = Record(line, null)
        if (next.bytes() > maxBytes) return
        val old = header
        if (old == null) capturedCount++ else retainedBytes -= old.bytes()
        header = next
        retainedBytes += next.bytes()
        enforceLimits()
    }

    @Synchronized
    fun append(line: String, errorKey: String? = null) {
        capturedCount++
        val next = Record(line, errorKey)
        if (next.bytes() > maxBytes) {
            evictedCount++
            consecutive = false
            return
        }
        val last = lines.lastOrNull()
        if (consecutive && errorKey != null && last != null && last.errorKey == errorKey) {
            val merged = last.copy(count = last.count + 1L)
            retainedBytes += merged.bytes() - last.bytes()
            lines[lines.lastIndex] = merged
        } else {
            lines.addLast(next)
            retainedBytes += next.bytes()
        }
        enforceLimits()
        consecutive = lines.isNotEmpty()
    }

    private fun enforceLimits() {
        while (lines.isNotEmpty() &&
            (lines.size + (if (header != null) 1 else 0) > maxEntries || retainedBytes > maxBytes)) {
            val removed = lines.removeFirst()
            retainedBytes -= removed.bytes()
            evictedCount += removed.count
        }
        if (lines.isEmpty()) consecutive = false
    }

    @Synchronized
    fun clear() {
        lines.clear()
        header = null
        retainedBytes = 0
        evictedCount = 0
        capturedCount = 0
        consecutive = false
    }

    @Synchronized
    fun stats(): LogJournalStats {
        val stored = lines.size.toLong() + (if (header != null) 1L else 0L)
        return LogJournalStats(capturedCount, stored, retainedBytes, evictedCount, maxEntries, maxBytes,
            capturedCount - stored - evictedCount)
    }

    @Synchronized
    fun snapshot(): LogJournalSnapshot =
        LogJournalSnapshot(listOfNotNull(header?.line) + lines.map { it.rendered() }, stats(), header != null)
}

internal data class LogJournalStats(
    val captured: Long,
    val stored: Long,
    val bytes: Long,
    val evicted: Long,
    val maxEntries: Int,
    val maxBytes: Int,
    val collapsed: Long = 0L
) {
    val truncated: Boolean get() = evicted > 0L
}

internal data class LogJournalSnapshot(
    val lines: List<String>,
    val stats: LogJournalStats,
    val hasSessionHeader: Boolean = false
) {
    fun writeTo(out: Appendable) {
        if (hasSessionHeader) out.append(lines.first()).append('\n')
        out.append("TG WS Proxy — complete retained diagnostic log\n")
        out.append("Captured lines: ").append(stats.captured.toString()).append('\n')
        out.append("Saved lines: ").append(stats.stored.toString()).append('\n')
        out.append("Consecutive duplicate errors/warnings collapsed: ").append(stats.collapsed.toString()).append('\n')
        out.append("Saved UTF-8 bytes (with newline): ").append(stats.bytes.toString()).append('\n')
        out.append("Older/missing lines discarded by retention limit: ").append(stats.evicted.toString()).append('\n')
        out.append("Retention limit: ").append(stats.maxEntries.toString())
            .append(" lines / ").append(stats.maxBytes.toString()).append(" bytes\n")
        out.append("Truncated: ").append(if (stats.truncated) "YES" else "NO").append("\n\n")
        for (line in if (hasSessionHeader) lines.drop(1) else lines) {
            out.append(line).append('\n')
        }
    }

    fun asText(): String = buildString { writeTo(this) }
}
