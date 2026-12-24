package info.gluek.passage

import org.junit.Assert.assertEquals
import org.junit.Test

class RouterHistoryTest {
    @Test
    fun copiesOnlyHistoryEventsOnceByKey() {
        val history = RouterHistory()
        val stall = "2026-01-01T00:00:01Z" to "stalled: relay-1 direct (first reply), paused for 2 min, count=1"
        val resume = "2026-01-01T00:00:02Z" to "resumed: relay-1 direct (first reply)"
        val events = listOf("2026-01-01T00:00:00Z" to "router started", stall, stall, resume)
        assertEquals(listOf(stall, resume), history.select(events))
        assertEquals(emptyList<Pair<String, String>>(), history.select(events))
        assertEquals(listOf(stall.first to "stalled: changed"), history.select(listOf(stall.first to "stalled: changed")))
        assertEquals(listOf("2026-01-01T00:00:03Z" to stall.second), history.select(listOf("2026-01-01T00:00:03Z" to stall.second)))
    }

    @Test
    fun keepsLegacyResumeAndUsesNeutralWording() {
        val history = RouterHistory()
        val event = "2026-01-01T00:00:01Z" to "unblocked: relay-1 direct (first reply)"
        assertEquals(listOf(event), history.select(listOf(event, event)))
        assertEquals("resumed: relay-1 direct (first reply)", neutralHistoryMessage(event.second))
        assertEquals(
            "stalled: relay-1 direct (first reply), paused for 2 min, count=1",
            neutralHistoryMessage("stalled: relay-1 direct (first reply), blocked for 2 min, count=1"),
        )
    }

    @Test
    fun copiesDisagreementOnceByKey() {
        val history = RouterHistory()
        val event = "2026-01-01T00:00:01Z" to "disagree: relay-1 probe=ok conn=stall via route-a"
        assertEquals(listOf(event), history.select(listOf(event, event)))
        assertEquals(emptyList<Pair<String, String>>(), history.select(listOf(event)))
        assertEquals(emptyList<Pair<String, String>>(), history.select(listOf("" to event.second)))
    }

    @Test
    fun copiesSkippedTrialLines() {
        val history = RouterHistory()
        val skipped = "2026-01-01T00:00:04Z" to "relay-1 direct: trial skipped, no new connection"
        assertEquals(listOf(skipped), history.select(listOf(skipped, skipped)))
    }

    @Test
    fun copiesSlowConnectLines() {
        val history = RouterHistory()
        val slow = "2026-01-01T00:00:03Z" to "slow: relay-1 direct connects slowly, tunnel first for 3 min, count=1"
        assertEquals(listOf(slow), history.select(listOf(slow, slow)))
    }

    @Test
    fun copiesHelperRestartLines() {
        val history = RouterHistory()
        val restarted = "2026-01-01T00:00:05Z" to "restarted: iroh helper (no answer)"
        val stopped = "2026-01-01T00:00:06Z" to "iroh helper stopped: idle"
        assertEquals(listOf(restarted), history.select(listOf(restarted, stopped, restarted)))
    }

    @Test
    fun copiesDistinctSimultaneousAndBackdatedEvents() {
        val history = RouterHistory()
        val first = "2026-01-01T00:00:02Z" to "stalled: relay-1 direct (first reply), paused for 2 min, count=2"
        val second = first.first to "stalled: relay-2 direct (first reply), paused for 2 min, count=2"
        val backdated = "2026-01-01T00:00:01Z" to "resumed: relay-1 direct (cooldown ended)"
        assertEquals(listOf(first, second), history.select(listOf(first, second, first)))
        assertEquals(listOf(backdated), history.select(listOf(backdated, second, backdated)))
        assertEquals(emptyList<Pair<String, String>>(), history.select(listOf("" to first.second)))
    }

    @Test
    fun copiesRouteAndVerdictLinesWithNeutralNamesOnly() {
        val history = RouterHistory()
        val kept = listOf(
            "relay-1 route direct -> tunnel (blocked)",
            "telegram state unknown -> direct (probe hosts 5/5 ok, network ok=true)",
            "relay-2 state blocked -> relays-down (probe hosts 0/1 ok, network ok=true)",
            "relay-3: previous network used the tunnel: starting there",
            "relay-3 used the tunnel on this network before: starting there",
            "relay-3: plain-start TLS port cut after the greeting, moving to the tunnel",
            "relay-1 direct: closed 1 DNS connections for the trial",
            "reference verdict: limited=true",
        ).map { "2026-01-01T00:00:01Z" to it }
        val named = listOf(
            "mail.example.org route direct -> tunnel (blocked)",
            "mail.example.org state unknown -> direct (probe hosts 1/1 ok, network ok=true)",
            "mail.example.org: previous run used the tunnel: starting there",
            "tunnel dial mail.example.org:993 failed: timeout",
        ).map { "2026-01-01T00:00:02Z" to it }
        assertEquals(kept, history.select(named + kept))
    }

    @Test
    fun boundsRouteAndVerdictLinesForTenMinutes() {
        val history = RouterHistory()
        fun routes(minute: String, count: Int) =
            (1..count).map { "2026-01-01T00:$minute:00Z" to "relay-$it route direct -> tunnel (blocked)" }
        fun verdicts(minute: String, count: Int) =
            (1..count).map { "2026-01-01T00:$minute:00Z" to "relay-$it state direct -> blocked (probe hosts 0/1 ok, network ok=true)" }
        assertEquals(routes("01", ROUTE_LINES), history.select(routes("01", ROUTE_LINES + 2)))
        // Verdicts have their own limit and carry the count of what was left out.
        val first = history.select(verdicts("02", VERDICT_LINES + 1))
        assertEquals(VERDICT_LINES, first.size)
        assertEquals(verdicts("02", 1)[0].second + " (+2 route or verdict lines not saved)", first[0].second)
        val stall = "2026-01-01T00:02:00Z" to "stalled: relay-1 direct (first reply), paused for 2 min, count=1"
        assertEquals(listOf(stall), history.select(listOf(stall)))
        // The next ten minutes start over.
        val later = history.select(routes("11", 1))
        assertEquals(listOf(routes("11", 1)[0].first to routes("11", 1)[0].second + " (+1 route or verdict lines not saved)"), later)
        assertEquals(emptyList<Pair<String, String>>(), history.select(routes("01", ROUTE_LINES + 2)))
    }

    @Test
    fun boundsSavedKeys() {
        val history = RouterHistory()
        val events = (1..1025).map { "2026-01-01T00:00:01Z" to "stalled: relay-$it direct" }
        assertEquals(events, history.select(events))
        assertEquals(emptyList<Pair<String, String>>(), history.select(events.drop(1)))
        assertEquals(listOf(events.first()), history.select(listOf(events.first())))
        assertEquals(emptyList<Pair<String, String>>(), history.select(listOf(events.first(), events.last())))
    }
}
