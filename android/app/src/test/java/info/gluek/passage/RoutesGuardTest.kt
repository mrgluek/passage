package info.gluek.passage

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RoutesGuardTest {
    private class Mem(raw: String? = null) : RoutesGuard.Store {
        val m = sortedMapOf<String, String>().also { if (raw != null) it[RoutesGuard.KEY] = raw }
        override fun all(): Map<String, String> = m.toMap()
        override fun put(key: String, value: String) { m[key] = value }
        override fun remove(key: String) { m.remove(key) }
        val backups get() = m.filterKeys { it.startsWith("routes_config.corrupt-") }
    }

    private val good = """{"routes":[{"id":"a","type":"http","priority":1}],"subscriptions":[{"name":"x"}],"route_edits":{}}"""

    @Test fun validAndEmptyAreReturnedAsIs() {
        for (raw in listOf(good, "", "{}")) {
            val s = Mem(raw)
            assertEquals(raw, RoutesGuard.read(s, 1000))
            assertTrue(s.backups.isEmpty())
            assertFalse(s.m.containsKey(RoutesGuard.NOTICE_KEY))
        }
        assertEquals("", RoutesGuard.read(Mem(), 1000))
    }

    @Test fun damagedInputsGiveEmptyAndKeepACopy() {
        val bad = listOf(
            good.dropLast(15), "not json at all", "[1,2]", "\"str\"", "42",
            """{"routes":"x"}""", """{"routes":[1]}""", """{"routes":[{"id":5,"type":"http"}]}""",
            """{"routes":[{"id":"a"}]}""", """{"subscriptions":{}}""", """{"route_edits":[]}""",
        )
        for (raw in bad) {
            val s = Mem(raw)
            assertEquals(raw, "", RoutesGuard.read(s, 1000))
            assertEquals(raw, raw, s.m[RoutesGuard.KEY])
            assertEquals(listOf(raw), s.backups.values.toList())
            assertEquals("1", s.m[RoutesGuard.NOTICE_KEY])
        }
    }

    @Test fun repeatedStartsDoNotAddCopies() {
        val s = Mem("{broken")
        repeat(5) { assertEquals("", RoutesGuard.read(s, 1000L + it * 5000)) }
        assertEquals(1, s.backups.size)
        assertEquals("{broken", s.m[RoutesGuard.KEY])
    }

    @Test fun keepsAtMostThreeNewest() {
        val s = Mem()
        for (i in 1..5) {
            s.m[RoutesGuard.KEY] = "{broken$i"
            RoutesGuard.read(s, i * 2_000_000L)
        }
        assertEquals(3, s.backups.size)
        assertEquals(listOf("{broken3", "{broken4", "{broken5"), s.backups.values.toList())
    }

    @Test fun sameSecondKeysDoNotCollide() {
        val s = Mem()
        for (i in 1..2) {
            s.m[RoutesGuard.KEY] = "{broken$i"
            RoutesGuard.read(s, 1000)
        }
        assertEquals(2, s.backups.size)
    }

    @Test fun backupNameIsUtc() {
        val s = Mem("{x")
        RoutesGuard.read(s, 0)
        assertEquals(listOf("routes_config.corrupt-19700101T000000Z"), s.backups.keys.toList())
    }
}
