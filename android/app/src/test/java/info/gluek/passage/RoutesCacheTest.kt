package info.gluek.passage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class RoutesCacheTest {
    private fun config(routes: Int, subs: Int = 2, edits: String = "{}"): String {
        val r = (0 until routes).joinToString(",") { """{"id":"r$it","type":"soar","priority":$it,"pad":"${"x".repeat(500)}"}""" }
        val s = (0 until subs).joinToString(",") { """{"name":"s$it","route_ids":["r$it"]}""" }
        return """{"routes":[$r],"subscriptions":[$s],"route_edits":$edits}"""
    }

    @Before fun fresh() = RoutesCache.clear()

    /** A refresh asks for the routes many times; the text is parsed once. */
    @Test fun oneParseForManyReadsOfTheSameText() {
        val text = config(300)
        val before = RoutesCache.parses
        repeat(12) {
            val p = RoutesCache.of(text)
            assertTrue(p.subscriptions.isNotEmpty() || p.hasSavedRoutes)
            p.installed(false)
            p.savedRoutes()
        }
        assertEquals(1, RoutesCache.parses - before)
    }

    @Test fun equalTextFromAnotherInstanceStillHits() {
        val a = config(5)
        val b = String(a.toCharArray())
        val before = RoutesCache.parses
        RoutesCache.of(a)
        RoutesCache.of(b)
        assertEquals(1, RoutesCache.parses - before)
    }

    @Test fun changedTextIsParsedAgain() {
        val before = RoutesCache.parses
        val one = RoutesCache.of(config(3))
        val two = RoutesCache.of(config(3, edits = """{"r1":{"off":true}}"""))
        assertEquals(2, RoutesCache.parses - before)
        assertEquals(3, one.installed(false).size)
        assertEquals(listOf("r0", "r2"), two.installed(false).map { it.id })
        assertFalse(two.savedRoutes().first { it.id == "r1" }.on)
        // Back to the first text: its entry was replaced, so it is parsed once more.
        assertEquals(3, RoutesCache.of(config(3)).installed(false).size)
        assertEquals(3, RoutesCache.parses - before)
    }

    @Test fun savedRoutesAreCopies() {
        val p = RoutesCache.of(config(2))
        p.savedRoutes()[0].priority = 99
        assertEquals(0, p.savedRoutes()[0].priority)
    }

    @Test fun emptyConfigUsesLegacyRouteOnlyWithAStoredLink() {
        val p = RoutesCache.of("")
        assertTrue(p.installed(false).isEmpty())
        assertEquals(listOf("legacy-dns"), p.installed(true).map { it.id })
        assertTrue(p.subscriptions.isEmpty())
        assertFalse(p.hasSavedRoutes)
    }

    @Test fun zoneOnlyConfigIsLegacy() {
        val p = RoutesCache.of("""{"zone":"example.org"}""")
        assertEquals(listOf("legacy-dns"), p.installed(false).map { it.id })
    }

    @Test fun ownerAndSortFollowTheConfig() {
        val p = RoutesCache.of("""{"routes":[{"id":"b","type":"soar","priority":2},{"id":"a","type":"http","priority":2},{"id":"m","type":"my","priority":1},{"id":"x","type":"other","priority":0}],"subscriptions":[{"name":"n","route_ids":["a"]}]}""")
        assertEquals(listOf("a", "b"), p.installed(false).map { it.id })
        assertEquals(listOf("a", "b", "m", "x"), p.savedRoutes().map { it.id }.sorted())
        assertEquals(1, p.subscriptions.size)
    }

    @Test fun subscriptionRowsAreCopies() {
        val p = RoutesCache.of(config(3))
        p.subscriptions[0].put("name", "changed")
        assertEquals("s0", p.subscriptions[0].getString("name"))
        assertEquals("s0", RoutesCache.of(config(3)).subscriptions[0].getString("name"))
    }

    @Test fun brokenRouteRowsGiveNothing() {
        val p = RoutesCache.of("""{"routes":[{"type":"soar"}]}""")
        assertTrue(p.installed(false).isEmpty())
        assertFalse(p.hasSavedRoutes)
    }

    /** The stored text is validated once for repeated reads and not copied from the whole store. */
    @Test fun guardReadsOneKeyAndChecksOnce() {
        class Counting(var raw: String) : RoutesGuard.Store {
            var gets = 0
            var alls = 0
            override fun all(): Map<String, String> { alls++; return mapOf(RoutesGuard.KEY to raw) }
            override fun get(key: String): String? { gets++; return raw }
            override fun put(key: String, value: String) {}
            override fun remove(key: String) {}
        }
        val s = Counting(config(50))
        repeat(10) { assertEquals(s.raw, RoutesGuard.read(s, 0)) }
        assertEquals(10, s.gets)
        assertEquals(0, s.alls)
        s.raw = "{broken"
        assertEquals("", RoutesGuard.read(s, 0))
    }
}
