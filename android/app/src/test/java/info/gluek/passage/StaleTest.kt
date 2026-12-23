package info.gluek.passage

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class StaleTest {
    private val day = 86_400L
    private val t0 = 1_800_000_000L

    private fun check(lastOk: Long, lastTry: Long, error: String = "network") =
        Stale.Check("a", "Example", lastOk = lastOk, lastTry = lastTry, lastError = error)

    private fun started(vararg checks: Stale.Check) = Stale.Routes().apply { start(t0, checks.toList()) }

    @Test fun routesOverdue() {
        val now = t0 + 3600
        val old = t0 - 7 * day
        val routes = started(check(old, t0 - day))
        fun days(c: Stale.Check) = routes.overdue(now, listOf(c)).singleOrNull()?.days
        assertEquals(7, days(check(old, now)))
        assertEquals(7, days(check(old, now, "signature")))
        assertEquals(null, days(check(old, t0 - day)))
        for (ok in listOf("", "unchanged", "collision")) assertEquals(null, days(check(old, now, ok)))
        assertEquals(null, days(check(now - Stale.ROUTES_AFTER, now)))
        assertEquals(5, days(check(now - Stale.ROUTES_AFTER - 1, now)))
        assertEquals(null, days(check(now + 30 * day, now)))
        assertEquals(null, days(check(0, now)))
        assertEquals(null, days(check(old, now).copy(closed = true)))
    }

    @Test fun routesAskForATryAfterARestartOrTheNetworkReturns() {
        val old = t0 - 7 * day
        val routes = started(check(old, old, ""))
        val failed = check(old, t0 + 60)
        assertEquals(1, routes.overdue(t0 + 3600, listOf(failed)).size)
        routes.start(t0 + 7200, listOf(failed))
        assertTrue(routes.overdue(t0 + 9000, listOf(failed)).isEmpty())
        assertEquals(1, routes.overdue(t0 + 9600, listOf(check(old, t0 + 9500))).size)
        assertTrue(routes.overdue(t0 + 20000, listOf(check(t0 + 19000, t0 + 19000, ""))).isEmpty())
    }

    /** Right after an upgrade a saved date from long ago is not an age yet. */
    @Test fun agesCountFromTheFirstRunAtTheEarliest() {
        assertEquals(t0, Stale.watchSince(0, t0))
        assertEquals(t0, Stale.watchSince(t0, t0 + day))
        assertEquals(t0, Stale.watchSince(t0 + day, t0))
        val old = t0 - 40 * day
        val routes = Stale.Routes().apply { start(t0, listOf(check(old, old, "")), t0) }
        assertTrue(routes.overdue(t0 + 60, listOf(check(old, t0 + 60))).isEmpty())
        val later = t0 + Stale.ROUTES_AFTER + 1
        assertEquals(5, routes.overdue(later, listOf(check(old, later))).single().days)
        // A success since then counts as it is.
        val fresh = check(t0 + 10 * day, t0 + 17 * day)
        assertEquals(7, routes.overdue(t0 + 17 * day, listOf(fresh)).single().days)
    }

    @Test fun aClockBehindAtTheStartDoesNotCountAnOldTry() {
        val stored = check(t0 - 7 * day, t0 - day)
        val routes = Stale.Routes().apply { start(t0 - 1000 * day, listOf(stored)) }
        assertTrue(routes.overdue(t0, listOf(stored)).isEmpty())
    }

    @Test fun furtherReleasesDoNotRestartTheCount() {
        var u = Stale.Update().start("1.0.0", t0).checked(t0, "1.0.1")
        assertEquals(Stale.Kind.NONE, u.due(t0 + 14 * day - 1, false).kind)
        assertEquals(Stale.Due(Stale.Kind.BEHIND, 14), u.due(t0 + 14 * day, false))
        u = u.checked(t0 + 7 * day, "1.0.2").checked(t0 + 13 * day, "1.0.3")
        assertEquals(Stale.Due(Stale.Kind.BEHIND, 15), u.due(t0 + 15 * day, false))
        // The state survives a restart.
        val restored = Stale.Update.decode(u.encode()).start("1.0.0", t0 + 16 * day)
        assertEquals(u, restored)
        assertEquals(Stale.Kind.NONE, restored.due(t0 - day, false).kind)
        val updated = restored.start("1.0.3", t0 + 17 * day)
        assertEquals(Stale.Kind.NONE, updated.due(t0 + 17 * day, false).kind)
        assertEquals(0L, updated.newerSince)
        assertEquals(Stale.Kind.NONE, u.checked(t0 + 20 * day, "").due(t0 + 40 * day, false).kind)
    }

    @Test fun remindLaterAndTheNotificationWaitFourteenDays() {
        val u = Stale.Update().start("1.0.0", t0).checked(t0, "1.0.1")
        val at = t0 + 14 * day
        assertFalse(u.notifyDue(at - 1))
        assertTrue(u.notifyDue(at))
        val told = u.copy(notifiedAt = at)
        assertFalse(told.notifyDue(at + Stale.REMIND_AFTER - 1))
        assertTrue(told.notifyDue(at + Stale.REMIND_AFTER))
        assertFalse(told.notifyDue(at - day))
        val later = u.copy(snoozedAt = at)
        assertTrue(later.snoozed(at + Stale.REMIND_AFTER - 1))
        assertFalse(later.notifyDue(at + Stale.REMIND_AFTER - 1))
        assertFalse(later.snoozed(at + Stale.REMIND_AFTER))
        assertTrue(later.snoozed(at - day))
    }

    @Test fun noCheckNeedsAFailedTry() {
        var u = Stale.Update().start("1.0.0", t0)
        val later = t0 + 14 * day
        assertEquals(Stale.Kind.NONE, u.due(later, false).kind)
        assertEquals(Stale.Due(Stale.Kind.NO_CHECK, 14), u.due(later, true))
        assertEquals(Stale.Kind.NONE, u.due(later - 1, true).kind)
        u = u.checked(later, "")
        assertEquals(Stale.Kind.NONE, u.due(later + 13 * day, true).kind)
        assertEquals(Stale.Kind.NONE, u.due(later - 30 * day, true).kind)
        assertEquals(Stale.Kind.BEHIND, u.checked(later, "1.0.1").due(later + 30 * day, true).kind)
    }

    private fun row(lastOk: Long, lastTry: Long, error: String = "", id: String = "0123456789abcdef") =
        JSONObject().put("id", id).put("name", "Example").put("last_ok", lastOk).put("last_try", lastTry).put("last_error", error)

    @Test fun mergeKeepsTheNewestCheckAcrossARestart() {
        val saved = listOf(row(t0 - 9 * day, t0 - 9 * day))
        val live = listOf(row(t0 - day, t0 - day, id = "01234567").put("issued_at", t0 - 20 * day))
        val stored = Stale.store(Stale.merge(saved, JSONObject(), live, t0))
        // The router restarted from the saved settings and failed to reach the sources.
        val after = Stale.merge(saved, stored, listOf(row(t0 - 9 * day, t0, "network", "01234567")), t0).single()
        assertEquals(t0 - day, after.lastOk)
        assertEquals(t0, after.lastTry)
        assertEquals("network", after.lastError)
        assertEquals(t0 - 20 * day, after.issuedAt)
    }

    @Test fun mergeDropsTimesFromAWrongClock() {
        val stored = Stale.store(listOf(Stale.Check("01234567", lastOk = t0 + 400 * day, lastTry = t0 + 400 * day)))
        val merged = Stale.merge(listOf(row(t0 - 9 * day, t0 - 9 * day)), stored, emptyList(), t0).single()
        assertEquals(t0 - 9 * day, merged.lastOk)
    }
}
