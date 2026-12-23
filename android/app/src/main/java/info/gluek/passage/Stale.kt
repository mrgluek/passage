package info.gluek.passage

import org.json.JSONObject

/**
 * The rules of the two quiet reminders, the same as the Go package
 * core/internal/stale. Times are unix seconds.
 */
object Stale {
    private const val DAY = 86_400L
    const val ROUTES_AFTER = 5 * DAY
    const val VERSION_AFTER_DAYS = 14
    const val CHECK_AFTER_DAYS = 14
    const val REMIND_AFTER = 14 * DAY

    /** Whole days from [then] to [now], or -1 when unset or later than now (a wrong clock). */
    fun days(now: Long, then: Long): Int =
        if (then <= 0 || now < then) -1 else ((now - then) / DAY).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()

    /** What the rules read of a subscription; [id] is its first eight characters. */
    data class Check(
        val id: String,
        val name: String = "",
        val closed: Boolean = false,
        val lastOk: Long = 0,
        val lastTry: Long = 0,
        val lastError: String = "",
        val issuedAt: Long = 0,
    ) {
        val failed get() = lastError !in listOf("", "unchanged", "collision")
    }

    data class Overdue(val id: String, val name: String, val days: Int)

    /** Where this run started, so that only a check made since then counts. */
    class Routes {
        private var since = 0L
        private var tries = emptyMap<String, Long>()
        private var watched = 0L

        /** The app's or the proxy's start, or the network's return; no age is counted from before [watched]. */
        fun start(now: Long, checks: List<Check>, watched: Long = 0) {
            this.watched = watched
            since = now
            tries = checks.associate { it.id to it.lastTry }
        }

        fun overdue(now: Long, checks: List<Check>): List<Overdue> = checks.filter {
            !it.closed && it.failed && it.lastTry >= since && it.lastTry != (tries[it.id] ?: 0L) &&
                it.lastOk > 0 && now - maxOf(it.lastOk, watched) > ROUTES_AFTER
        }.map { Overdue(it.id, it.name, days(now, maxOf(it.lastOk, watched))) }
    }

    /**
     * When checks began to be counted: [stored], or [now] on the first run.
     * Older versions saved a successful check only when the routes changed,
     * so an earlier date says nothing.
     */
    fun watchSince(stored: Long, now: Long): Long = if (stored in 1..now) stored else now

    enum class Kind { NONE, BEHIND, NO_CHECK }

    data class Due(val kind: Kind, val days: Int = 0)

    /** What the update reminder remembers across restarts. */
    data class Update(
        val app: String = "",
        val newer: String = "",
        val newerSince: Long = 0,
        val checkedAt: Long = 0,
        val watchSince: Long = 0,
        val snoozedAt: Long = 0,
        val notifiedAt: Long = 0,
    ) {
        /** Binds the state to the installed version; updating clears the count. */
        fun start(version: String, now: Long): Update =
            if (app == version && watchSince != 0L) this
            else Update(app = version, checkedAt = checkedAt, watchSince = now)

        /** A successful check; [version] is empty when this is the latest. */
        fun checked(now: Long, version: String): Update {
            val seen = copy(checkedAt = now, newer = version)
            return when {
                version.isEmpty() -> seen.copy(newerSince = 0, snoozedAt = 0, notifiedAt = 0)
                newerSince == 0L -> seen.copy(newerSince = now)
                else -> seen
            }
        }

        /** The reminder due now, snoozed or not; [failed]: a check since the start failed. */
        fun due(now: Long, failed: Boolean): Due {
            if (newer.isNotEmpty()) {
                val d = days(now, newerSince)
                if (d >= VERSION_AFTER_DAYS) return Due(Kind.BEHIND, d)
            }
            val d = days(now, maxOf(checkedAt, watchSince))
            return if (failed && d >= CHECK_AFTER_DAYS) Due(Kind.NO_CHECK, d) else Due(Kind.NONE)
        }

        /** "Remind me later" was pressed less than 14 days ago. */
        fun snoozed(now: Long): Boolean = snoozedAt != 0L && now - snoozedAt < REMIND_AFTER

        /** The system notification: only for a known version, at most once in 14 days. */
        fun notifyDue(now: Long): Boolean =
            due(now, false).kind == Kind.BEHIND && !snoozed(now) && (notifiedAt == 0L || now - notifiedAt >= REMIND_AFTER)

        fun encode(): String = JSONObject().put("app", app).put("newer", newer).put("newer_since", newerSince)
            .put("checked", checkedAt).put("watch_since", watchSince).put("snoozed", snoozedAt)
            .put("notified", notifiedAt).toString()

        companion object {
            fun decode(value: String): Update = try {
                val o = JSONObject(value)
                Update(o.optString("app"), o.optString("newer"), o.optLong("newer_since"), o.optLong("checked"),
                    o.optLong("watch_since"), o.optLong("snoozed"), o.optLong("notified"))
            } catch (_: Exception) {
                Update()
            }
        }
    }

    /**
     * One row per subscription from the saved settings, what was [stored] of
     * earlier checks and the router's [live] rows. Android saves the settings
     * only when routes change, so the newest of the three wins.
     */
    fun merge(saved: List<JSONObject>, stored: JSONObject, live: List<JSONObject>, now: Long): List<Check> = saved.map { row ->
        val id = row.optString("id").take(8)
        val all = listOfNotNull(row, stored.optJSONObject(id), live.firstOrNull { it.optString("id").take(8) == id })
        // A time from a wrong clock must not outlive the clock's correction.
        fun past(key: String) = all.map { it.optLong(key) }.filter { it <= now + DAY }.maxOrNull()
            ?: all.maxOf { it.optLong(key) }
        val ok = past("last_ok")
        val tried = past("last_try")
        val last = all.lastOrNull { it.optLong("last_try") == tried }
        Check(id, Subscriptions.displayName(row.optString("name")), Subscriptions.isClosed(row), ok, tried,
            last?.optString("last_error").orEmpty(), all.maxOf { it.optLong("issued_at") })
    }

    /** The form [merge] takes back as stored. */
    fun store(checks: List<Check>): JSONObject {
        val out = JSONObject()
        for (c in checks) out.put(c.id, JSONObject().put("id", c.id).put("last_ok", c.lastOk).put("last_try", c.lastTry)
            .put("last_error", c.lastError).put("issued_at", c.issuedAt))
        return out
    }
}
