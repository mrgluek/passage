package info.gluek.passage

import android.content.Context
import org.json.JSONObject

/** The reminders' saved state and what this process has tried; the rules are in [Stale]. */
object StaleNotices {
    private val routes = Stale.Routes()

    /** An update check since the start failed. */
    @Volatile private var updateFailed = false

    private fun now() = System.currentTimeMillis() / 1000

    /** The app's or the proxy's start, or the network's return: only later tries count. */
    @Synchronized
    fun start(context: Context) {
        val settings = Settings(context)
        val now = now()
        val watched = Stale.watchSince(settings.routesWatchSince, now)
        if (watched != settings.routesWatchSince) settings.routesWatchSince = watched
        routes.start(now, checks(context), watched)
        updateFailed = false
        val watch = Stale.Update.decode(settings.updateWatch)
        val started = watch.start(Updater.version(context), now())
        if (started != watch) settings.updateWatch = started.encode()
    }

    /** The subscriptions, with [status]'s newer check results when it is given. */
    @Synchronized
    fun checks(context: Context, status: JSONObject? = null): List<Stale.Check> {
        val settings = Settings(context)
        val saved = settings.subscriptions
        val stored = try { JSONObject(settings.subscriptionChecks) } catch (_: Exception) { JSONObject() }
        val live = status?.let { Subscriptions.rows(it) }.orEmpty()
        val merged = Stale.merge(saved, stored, live, now())
        if (status != null) {
            val value = Stale.store(merged).toString()
            if (value != settings.subscriptionChecks) settings.subscriptionChecks = value
        }
        return merged
    }

    fun overdue(context: Context): List<Stale.Overdue> {
        val checks = checks(context)
        return synchronized(this) { routes.overdue(now(), checks) }
    }

    /** The home screen's routes line, or null. */
    fun routesText(context: Context): String? {
        val due = overdue(context)
        if (due.isEmpty()) return null
        val res = context.resources
        if (Settings(context).subscriptions.count { !Subscriptions.isClosed(it) } == 1) {
            return res.getQuantityString(R.plurals.stale_routes, due[0].days, due[0].days)
        }
        return context.getString(R.string.stale_routes_named,
            due.joinToString(", ") { res.getQuantityString(R.plurals.stale_sub, it.days, it.name, it.days) })
    }

    @Synchronized
    fun checked(context: Context, newer: String) {
        updateFailed = false
        val settings = Settings(context)
        settings.updateWatch = Stale.Update.decode(settings.updateWatch).checked(now(), newer).encode()
    }

    fun checkFailed() {
        updateFailed = true
    }

    private fun watch(context: Context): Stale.Update {
        val watch = Stale.Update.decode(Settings(context).updateWatch)
        return if (watch.newer.isEmpty() || Updater.newer(watch.newer, Updater.version(context))) watch
            else watch.copy(newer = "")
    }

    private fun due(context: Context): Stale.Due {
        if (!Updater.canUpdate) return Stale.Due(Stale.Kind.NONE)
        // With daily checks turned off, not checking is the user's choice.
        return watch(context).due(now(), updateFailed && Settings(context).updateChecks)
    }

    data class Reminder(val kind: Stale.Kind, val days: Int, val version: String)

    /** The reminder to show; [ordinary] says the update card already shows. */
    fun reminder(context: Context, ordinary: Boolean): Reminder? {
        val due = due(context)
        val watch = watch(context)
        if (due.kind == Stale.Kind.NONE || ordinary || watch.snoozed(now())) return null
        return Reminder(due.kind, due.days, watch.newer)
    }

    @Synchronized
    fun remindLater(context: Context) {
        val settings = Settings(context)
        settings.updateWatch = Stale.Update.decode(settings.updateWatch).copy(snoozedAt = now()).encode()
    }

    /** Posts the system notification when it is due. */
    @Synchronized
    fun notifyIfDue(context: Context) {
        if (!Updater.canUpdate) return
        val watch = watch(context)
        if (!watch.notifyDue(now())) return
        Updater.notifyBehind(context, Stale.days(now(), watch.newerSince), watch.newer)
        val settings = Settings(context)
        settings.updateWatch = Stale.Update.decode(settings.updateWatch).copy(notifiedAt = now()).encode()
    }

    /** For a report: ages in days only. */
    fun report(context: Context): JSONObject {
        val checks = checks(context)
        val out = JSONObject()
            .put("routes_refresh_age_days", org.json.JSONArray(checks.filter { !it.closed }.map { Stale.days(now(), it.lastOk) }))
            .put("routes_notice", if (overdue(context).isEmpty()) "none" else "shown")
        if (!Updater.canUpdate) return out
        val watch = watch(context)
        if (watch.newer.isNotEmpty()) out.put("update_version_age_days", Stale.days(now(), watch.newerSince))
        out.put("update_check_age_days", Stale.days(now(), watch.checkedAt))
        val ordinary = UpdateFlow.homeVisible(Updater.snapshot(context), Settings(context).dismissedUpdate)
        return out.put("update_notice", when {
            due(context).kind == Stale.Kind.NONE -> "none"
            reminder(context, ordinary) != null -> "shown"
            else -> "hidden"
        })
    }
}
