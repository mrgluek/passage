package info.gluek.passage

internal fun neutralHistoryMessage(message: String): String = when {
    message.startsWith("unblocked:") -> "resumed:" + message.removePrefix("unblocked:")
    message.startsWith("stalled:") -> message.replaceFirst("), blocked for ", "), paused for ")
    else -> message
}

// Only neutral group names match: a line that names a host is never saved.
private val routeLine = Regex(
    """^(relay-\d+|telegram)( route [a-z]+ -> [a-z]+ \(|: previous (run|network) used the tunnel: | used the tunnel on this network before: |: plain-start TLS port cut )""",
)
private val verdictLine = Regex("""^((relay-\d+|telegram) state [a-z-]+ -> [a-z-]+ \(|reference verdict: limited=)""")
private val trialRelease = Regex("""^(relay-\d+|telegram) (direct|smart): closed \d+ DNS connections for the trial$""")

/** Route and verdict lines saved per ten minutes; a flapping network must not push out the rest. */
internal const val ROUTE_LINES = 12
internal const val VERDICT_LINES = 8

internal class RouterHistory {
    private val copied = linkedSetOf<Pair<String, String>>()
    private val saved = LinkedHashMap<String, Int>()
    private var skipped = 0

    fun select(events: List<Pair<String, String>>): List<Pair<String, String>> =
        events.mapNotNull { event ->
            val (time, message) = event
            val route = routeLine.containsMatchIn(message)
            val limited = route || verdictLine.containsMatchIn(message)
            val isHistory = limited || trialRelease.matches(message) ||
                message.startsWith("stalled:") || message.startsWith("resumed:") ||
                message.startsWith("unblocked:") || message.startsWith("disagree:") || message.startsWith("slow:") || message.startsWith("restarted:") ||
                message.contains(": trial skipped,")
            val isNew = time.isNotEmpty() && isHistory && copied.add(event)
            if (copied.size > 1024) copied.remove(copied.first())
            when {
                !isNew -> null
                !limited -> event
                else -> limit(event, route)
            }
        }

    private fun limit(event: Pair<String, String>, route: Boolean): Pair<String, String>? {
        // The first 15 characters of an RFC 3339 time name its ten minutes.
        val window = "$route ${event.first.take(15)}"
        val count = saved[window] ?: 0
        if (count >= if (route) ROUTE_LINES else VERDICT_LINES) {
            skipped++
            return null
        }
        saved[window] = count + 1
        if (saved.size > 16) saved.remove(saved.keys.first())
        if (skipped == 0) return event
        val note = " (+$skipped route or verdict lines not saved)"
        skipped = 0
        return event.first to event.second + note
    }
}
